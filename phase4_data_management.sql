-- SHPV Phase 4: secure Data Management (clear / reset) + user access detail.
-- Additive. Nothing is deleted by this migration. All "clears" are SOFT deletes (rows stay in the database, recoverable by an admin).

-- 1) Employees can never soft-delete production rows (server-side); only Admin / Super Admin can.
drop policy if exists shpv_ins on public.shpv_records;
drop policy if exists shpv_upd on public.shpv_records;
create policy shpv_ins on public.shpv_records for insert to authenticated
  with check (public.can_write(kind, station) and (not deleted or public.is_admin_user()));
create policy shpv_upd on public.shpv_records for update to authenticated
  using (public.can_write(kind, station))
  with check (public.can_write(kind, station) and (not deleted or public.is_admin_user()));

-- 2) one user's details for the Access page (Admin / Super Admin)
create or replace function public.admin_user_detail(p_user uuid) returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  return (select jsonb_build_object('id',p.id,'name',p.employee_name,'employee_id',p.employee_id,'email',p.email,'mobile',p.mobile,'department',p.department,'designation',p.designation,
            'status',p.status,'role',r.role,'permissions',r.permissions,'requested_at',p.requested_at,'reviewed_at',p.reviewed_at,'note',p.review_note)
          from public.profiles p join public.user_roles r on r.user_id = p.id where p.id = p_user);
end $$;

-- 3) list the entries of one date (Admin) so a single entry can be chosen
create or replace function public.admin_entries(p_date date) returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('rkey',rkey,'kind',kind,'station',station,'shift',shift,'pp',pp,'at',server_ts) order by station, shift, pp)
                   from public.shpv_records where report_date = p_date and kind in ('cur','sav','ext') and not deleted), '[]'::jsonb);
end $$;

-- 4) A. clear ONE selected entry
create or replace function public.admin_clear_entry(p_rkey text) returns jsonb language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  update public.shpv_records set deleted = true, base_ver = version, client_ts = (extract(epoch from clock_timestamp())*1000)::bigint, updated_by = 'admin-clear'
   where rkey = p_rkey and kind in ('cur','sav','ext','bak') and not deleted;
  get diagnostics n = row_count;
  if n = 0 then raise exception 'entry not found or already cleared'; end if;
  perform public.audit_add('data cleared: entry', p_rkey, '{}'::jsonb);
  return jsonb_build_object('cleared', n);
end $$;

-- 5) B. clear ONE station for ONE date (optionally one shift)
create or replace function public.admin_clear_station(p_station text, p_date date, p_shift text default null) returns jsonb language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  if p_date is null or p_station is null then raise exception 'station and date are required'; end if;
  update public.shpv_records set deleted = true, base_ver = version, client_ts = (extract(epoch from clock_timestamp())*1000)::bigint, updated_by = 'admin-clear'
   where station = p_station and report_date = p_date and (p_shift is null or p_shift = '' or shift = p_shift) and kind in ('cur','sav','ext','bak') and not deleted;
  get diagnostics n = row_count;
  perform public.audit_add('data cleared: station', p_station || ' | ' || p_date::text || coalesce(' | shift ' || nullif(p_shift,''), ''), jsonb_build_object('rows', n));
  return jsonb_build_object('cleared', n);
end $$;

-- 6) C. clear ALL records of ONE date (all stations, all shifts)
create or replace function public.admin_clear_date(p_date date) returns jsonb language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  if p_date is null then raise exception 'date is required'; end if;
  update public.shpv_records set deleted = true, base_ver = version, client_ts = (extract(epoch from clock_timestamp())*1000)::bigint, updated_by = 'admin-clear'
   where report_date = p_date and kind in ('cur','sav','ext','bak') and not deleted;
  get diagnostics n = row_count;
  perform public.audit_add('data cleared: date', p_date::text, jsonb_build_object('rows', n));
  return jsonb_build_object('cleared', n);
end $$;

-- 7) D. CLEAR ALL DATA & RESET - SUPER ADMIN ONLY, exact phrase required, full snapshot taken first.
--    Clears production data (live shifts, saved shifts, Pre EL/Final EL/FG reports, auto-backups).
--    KEEPS: user accounts, roles, permissions, targets/settings, audit log, record history, database configuration.
create or replace function public.admin_reset_all(p_confirm text) returns jsonb language plpgsql security definer set search_path = public as $$
declare n int; t text := 'shpv_reset_backup_' || to_char(now(), 'YYYYMMDD_HH24MISS');
begin
  if not public.is_super_admin() then raise exception 'forbidden: super admin only'; end if;
  if p_confirm is distinct from 'RESET ALL DATA' then raise exception 'confirmation phrase does not match'; end if;
  execute format('create table public.%I as select * from public.shpv_records', t);
  execute format('alter table public.%I enable row level security', t);
  execute format('revoke all on public.%I from anon, authenticated', t);
  update public.shpv_records set deleted = true, base_ver = version, client_ts = (extract(epoch from clock_timestamp())*1000)::bigint, updated_by = 'admin-reset'
   where kind in ('cur','sav','ext','bak') and not deleted;
  get diagnostics n = row_count;
  perform public.audit_add('RESET ALL DATA', t, jsonb_build_object('rows', n, 'backup_table', t));
  return jsonb_build_object('cleared', n, 'backup', t);
end $$;

do $$ declare f text; begin
  foreach f in array array['admin_user_detail(uuid)','admin_entries(date)','admin_clear_entry(text)','admin_clear_station(text,date,text)','admin_clear_date(date)','admin_reset_all(text)'] loop
    execute 'revoke all on function public.' || f || ' from public, anon';
    execute 'grant execute on function public.' || f || ' to authenticated';
  end loop;
end $$;
