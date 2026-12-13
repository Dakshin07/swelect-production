-- SHPV Phase 1b: Audit Log + admin-only Settings (targets). Additive; no table is dropped or recreated.
create table if not exists public.audit_log (
  id bigserial primary key,
  at timestamptz not null default now(),
  actor uuid,
  actor_name text not null default 'system',
  action text not null check (char_length(action) <= 60),
  target text not null default '' check (char_length(target) <= 240),
  details jsonb not null default '{}'::jsonb
);
create index if not exists audit_log_at on public.audit_log (at desc);
alter table public.audit_log enable row level security;
drop policy if exists audit_sel on public.audit_log;
create policy audit_sel on public.audit_log for select to authenticated using (public.is_admin_user());
revoke all on public.audit_log from anon, authenticated;
grant select on public.audit_log to authenticated;

create or replace function public.audit_add(p_action text, p_target text, p_details jsonb default '{}') returns void
language plpgsql security definer set search_path = public as $$
begin
  insert into public.audit_log (actor, actor_name, action, target, details)
  values (auth.uid(), coalesce((select employee_name from public.profiles where id = auth.uid()), 'system'), left(p_action, 60), left(coalesce(p_target,''), 240), coalesce(p_details, '{}'::jsonb));
end $$;
revoke all on function public.audit_add(text, text, jsonb) from public, anon, authenticated;

-- production changes are logged by the database itself (the live working shift is throttled to 1 entry / 10 min per user)
create or replace function public.shpv_audit() returns trigger language plpgsql security definer set search_path = public as $$
declare act text; tgt text;
begin
  if new.kind = 'bak' then return null; end if;
  if tg_op = 'INSERT' then act := 'create'; elsif new.deleted and not old.deleted then act := 'delete'; elsif old.deleted and not new.deleted then act := 'restore'; else act := 'edit'; end if;
  tgt := new.kind || ' | ' || new.station || coalesce(' | ' || new.report_date::text, '') || case when new.shift <> '' then ' | shift ' || new.shift else '' end || case when new.pp <> '' then ' | PP ' || new.pp else '' end;
  if new.kind = 'cur' and act in ('create','edit') and exists (select 1 from public.audit_log a where a.target = tgt and a.actor is not distinct from auth.uid() and a.at > now() - interval '10 minutes') then return null; end if;
  perform public.audit_add('report ' || act, tgt, jsonb_build_object('version', new.version, 'rkey', new.rkey));
  return null;
end $$;
revoke all on function public.shpv_audit() from public, anon, authenticated;
drop trigger if exists shpv_audit on public.shpv_records;
create trigger shpv_audit after insert or update on public.shpv_records for each row execute function public.shpv_audit();

-- Settings (targets) are admin-only on the SERVER; employees keep station data entry rights
create or replace function public.can_write(p_kind text, p_station text) returns boolean language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    public.is_admin_user() or (p_kind <> 'tgt' and exists (
      select 1 from public.user_roles r where r.user_id = auth.uid()
        and coalesce((r.permissions->>'enter_data')::boolean, true)
        and (r.permissions->'stations' is null or jsonb_typeof(r.permissions->'stations') = 'null' or r.permissions->'stations' ? p_station)))) $$;

-- log admin actions (same logic as before + audit entries)
create or replace function public.admin_review_request(p_user uuid, p_decision text, p_note text default null) returns void language plpgsql security definer set search_path = public as $$
declare nm text;
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_decision not in ('approve','reject') then raise exception 'bad decision'; end if;
  if p_user = auth.uid() then raise exception 'cannot review yourself'; end if;
  update public.profiles set status = case when p_decision = 'approve' then 'approved' else 'rejected' end, reviewed_by = auth.uid(), reviewed_at = now(), review_note = left(p_note, 300)
   where id = p_user and status in ('pending','rejected') returning employee_name into nm;
  if not found then raise exception 'request not pending'; end if;
  update public.user_registration_requests set status = case when p_decision = 'approve' then 'approved' else 'rejected' end, reviewed_by = auth.uid(), reviewed_at = now(), review_note = left(p_note, 300) where user_id = p_user and status in ('pending','rejected');
  update public.admin_notifications set read_at = now() where ref_user = p_user and read_at is null;
  perform public.audit_add('user ' || p_decision, nm, jsonb_build_object('user', p_user, 'note', p_note));
end $$;

create or replace function public.admin_set_status(p_user uuid, p_status text) returns void language plpgsql security definer set search_path = public as $$
declare nm text;
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_status not in ('approved','deactivated','pending') then raise exception 'bad status'; end if;
  if p_user = auth.uid() or exists (select 1 from public.user_roles where user_id = p_user and role = 'super_admin') then raise exception 'cannot change the super admin'; end if;
  update public.profiles set status = p_status, reviewed_by = auth.uid(), reviewed_at = now() where id = p_user returning employee_name into nm;
  perform public.audit_add('user status -> ' || p_status, nm, jsonb_build_object('user', p_user));
end $$;

create or replace function public.admin_set_role(p_user uuid, p_role text) returns void language plpgsql security definer set search_path = public as $$
declare nm text;
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_role not in ('admin','employee') then raise exception 'role not assignable'; end if;
  if p_user = auth.uid() or exists (select 1 from public.user_roles where user_id = p_user and role = 'super_admin') then raise exception 'cannot change the super admin'; end if;
  update public.user_roles set role = p_role, updated_by = auth.uid(), updated_at = now() where user_id = p_user;
  select employee_name into nm from public.profiles where id = p_user;
  perform public.audit_add('user role -> ' || p_role, nm, jsonb_build_object('user', p_user));
end $$;

create or replace function public.admin_set_permissions(p_user uuid, p_perms jsonb) returns void language plpgsql security definer set search_path = public as $$
declare nm text;
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if jsonb_typeof(p_perms) <> 'object' then raise exception 'bad permissions'; end if;
  update public.user_roles set permissions = jsonb_build_object(
      'enter_data', coalesce((p_perms->>'enter_data')::boolean, true),
      'edit_reports', coalesce((p_perms->>'edit_reports')::boolean, true),
      'export', coalesce((p_perms->>'export')::boolean, true),
      'stations', case when jsonb_typeof(p_perms->'stations') = 'array' then p_perms->'stations' else 'null'::jsonb end),
    updated_by = auth.uid(), updated_at = now()
  where user_id = p_user and role <> 'super_admin';
  select employee_name into nm from public.profiles where id = p_user;
  perform public.audit_add('user permissions changed', nm, p_perms);
end $$;

create or replace function public.admin_audit(p_limit int default 200) returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  return coalesce((select jsonb_agg(to_jsonb(a)) from (select id, at, actor_name, action, target from public.audit_log order by at desc limit least(greatest(p_limit,1),500)) a), '[]'::jsonb);
end $$;
revoke all on function public.admin_audit(int) from public, anon;
grant execute on function public.admin_audit(int) to authenticated;
