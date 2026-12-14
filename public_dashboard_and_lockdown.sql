-- SHPV: PUBLIC READ-ONLY LIVE DASHBOARD + production lock-down (phase 2)
-- Does not delete or change any production row. Takes a timestamped snapshot first.

-- 0) snapshot of all current production rows (no access for anon / authenticated)
do $$ declare t text := 'shpv_backup_' || to_char(now(), 'YYYYMMDD_HH24MISS'); begin
  execute format('create table public.%I as select * from public.shpv_records', t);
  execute format('alter table public.%I enable row level security', t);
  execute format('revoke all on public.%I from anon, authenticated', t);
end $$;

-- 1) production table: ONLY approved, logged-in users (visitors have NO direct access)
drop policy if exists shpv_select on public.shpv_records;
drop policy if exists shpv_insert on public.shpv_records;
drop policy if exists shpv_update on public.shpv_records;
drop policy if exists shpv_hist_select on public.shpv_record_history;
drop policy if exists shpv_sel on public.shpv_records;
drop policy if exists shpv_ins on public.shpv_records;
drop policy if exists shpv_upd on public.shpv_records;
drop policy if exists shpv_hist_sel on public.shpv_record_history;
create policy shpv_sel on public.shpv_records for select to authenticated using (public.is_active_user());
create policy shpv_ins on public.shpv_records for insert to authenticated with check (public.can_write(kind, station));
create policy shpv_upd on public.shpv_records for update to authenticated using (public.can_write(kind, station)) with check (public.can_write(kind, station));
create policy shpv_hist_sel on public.shpv_record_history for select to authenticated using (public.is_admin_user());
revoke all on public.shpv_records, public.shpv_record_history from anon, authenticated;
grant select, insert, update on public.shpv_records to authenticated;
grant select on public.shpv_record_history to authenticated;

-- 2) public, READ-ONLY dashboard feed: a function that returns only dashboard data
--    (live shifts, saved shifts, Pre EL / Final EL / FG reports, targets). It never returns backups,
--    history, user data, device ids, or the confidential Stringer cell price.
create or replace function public.public_dashboard(p_since timestamptz default null, p_limit int default 1000) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(x) order by x.server_ts), '[]'::jsonb) from (
    select r.rkey, r.kind, r.station, r.report_date, r.shift, r.pp, r.deleted, r.version, r.server_ts,
           case when r.deleted then '{}'::jsonb
                when r.payload ? 'state' then (r.payload - 'cellPrice') || jsonb_build_object('state', (r.payload->'state') - 'cellPrice')
                else r.payload - 'cellPrice' end as payload
    from public.shpv_records r
    where r.kind in ('cur','sav','ext','tgt')
      and ((p_since is null and not r.deleted) or (p_since is not null and r.server_ts > p_since))
    order by r.server_ts
    limit least(greatest(p_limit, 1), 2000)) x $$;
revoke all on function public.public_dashboard(timestamptz, int) from public;
grant execute on function public.public_dashboard(timestamptz, int) to anon, authenticated;

-- 3) realtime heartbeat for public viewers: one row, no production data. Visitors listen to it and then re-read the feed.
create table if not exists public.public_feed (
  id int primary key check (id = 1),
  ticks bigint not null default 0,
  at timestamptz not null default now()
);
insert into public.public_feed (id) values (1) on conflict do nothing;
alter table public.public_feed enable row level security;
drop policy if exists pf_sel on public.public_feed;
create policy pf_sel on public.public_feed for select to anon, authenticated using (true);
revoke all on public.public_feed from anon, authenticated;
grant select on public.public_feed to anon, authenticated;
alter table public.public_feed replica identity full;

create or replace function public.public_feed_tick() returns trigger language plpgsql security definer set search_path = public as $$
begin update public.public_feed set ticks = ticks + 1, at = now() where id = 1; return null; end $$;
revoke all on function public.public_feed_tick() from public, anon, authenticated;
drop trigger if exists shpv_feed_tick on public.shpv_records;
create trigger shpv_feed_tick after insert or update on public.shpv_records for each statement execute function public.public_feed_tick();
do $$ begin alter publication supabase_realtime add table public.public_feed; exception when duplicate_object then null; end $$;

-- ROLLBACK (only if ever needed; re-opens public write access - NOT recommended):
--   drop policy shpv_sel on public.shpv_records; ... recreate the old anon policies from supabase_setup.sql
