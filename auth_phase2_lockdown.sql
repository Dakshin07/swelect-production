-- SHPV PHASE 2 - LOCK PRODUCTION DATA TO APPROVED USERS ONLY
-- Run ONLY AFTER: (1) the new login version of index.html is live, and (2) your Super Admin account works.
-- Before it takes effect the database snapshots the current production rows (safe to re-run).
create table if not exists public.shpv_records_backup_phase2 (like public.shpv_records);
insert into public.shpv_records_backup_phase2 select * from public.shpv_records on conflict do nothing;
alter table public.shpv_records_backup_phase2 enable row level security;
revoke all on public.shpv_records_backup_phase2 from anon, authenticated;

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
-- No DELETE rights exist for anyone from the website. Deletes stay soft (recoverable).
