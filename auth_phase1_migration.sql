-- SHPV LOGIN + ADMIN APPROVAL - PHASE 1 (additive; does NOT change or delete production data)
-- 1) safety copy of existing production rows (no access for anon/authenticated)
create table if not exists public.shpv_records_backup_pre_auth as select * from public.shpv_records;
alter table public.shpv_records_backup_pre_auth enable row level security;
revoke all on public.shpv_records_backup_pre_auth from anon, authenticated;

-- 2) tables
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  employee_name text not null check (char_length(employee_name) between 2 and 100),
  employee_id text not null check (char_length(employee_id) between 1 and 40),
  email text not null check (char_length(email) between 5 and 200),
  mobile text not null default '' check (char_length(mobile) <= 20),
  department text not null default '' check (char_length(department) <= 80),
  designation text not null default '' check (char_length(designation) <= 80),
  status text not null default 'pending' check (status in ('pending','approved','rejected','deactivated')),
  requested_at timestamptz not null default now(),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  review_note text check (char_length(review_note) <= 300),
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_employee_id_uq on public.profiles (lower(employee_id));
create unique index if not exists profiles_email_uq on public.profiles (lower(email));

create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'employee' check (role in ('super_admin','admin','employee')),
  permissions jsonb not null default '{"enter_data":true,"edit_reports":true,"export":true,"stations":null}'::jsonb,
  updated_by uuid,
  updated_at timestamptz not null default now()
);
create unique index if not exists only_one_super_admin on public.user_roles ((role)) where role = 'super_admin';

create table if not exists public.user_registration_requests (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  employee_name text, employee_id text, email text, department text, designation text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  submitted_at timestamptz not null default now(),
  reviewed_by uuid, reviewed_at timestamptz, review_note text
);
create table if not exists public.admin_notifications (
  id bigserial primary key,
  kind text not null default 'registration',
  message text not null check (char_length(message) <= 300),
  ref_user uuid references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  read_at timestamptz
);

-- 3) helper functions (server-side role checks; never trust the browser)
create or replace function public.is_active_user() returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles p where p.id = auth.uid() and p.status = 'approved') $$;
create or replace function public.is_admin_user() returns boolean language sql stable security definer set search_path = public as $$
  select public.is_active_user() and exists (select 1 from public.user_roles r where r.user_id = auth.uid() and r.role in ('admin','super_admin')) $$;
create or replace function public.is_super_admin() returns boolean language sql stable security definer set search_path = public as $$
  select public.is_active_user() and exists (select 1 from public.user_roles r where r.user_id = auth.uid() and r.role = 'super_admin') $$;
create or replace function public.can_write(p_kind text, p_station text) returns boolean language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    public.is_admin_user() or exists (
      select 1 from public.user_roles r where r.user_id = auth.uid()
        and coalesce((r.permissions->>'enter_data')::boolean, true)
        and (p_kind = 'tgt' or r.permissions->'stations' is null or jsonb_typeof(r.permissions->'stations') = 'null' or r.permissions->'stations' ? p_station))) $$;

-- 4) new auth user -> PENDING profile + request + admin notification. Role is ALWAYS employee/pending (browser input is ignored).
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
declare m jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb); nm text; eid text;
begin
  nm  := left(trim(coalesce(m->>'employee_name','')), 100);
  eid := left(trim(coalesce(m->>'employee_id','')), 40);
  insert into public.profiles (id, employee_name, employee_id, email, mobile, department, designation, status)
  values (new.id, nm, eid, lower(new.email), left(coalesce(m->>'mobile',''),20), left(coalesce(m->>'department',''),80), left(coalesce(m->>'designation',''),80), 'pending');
  insert into public.user_roles (user_id, role) values (new.id, 'employee');
  insert into public.user_registration_requests (user_id, employee_name, employee_id, email, department, designation)
  values (new.id, nm, eid, lower(new.email), left(coalesce(m->>'department',''),80), left(coalesce(m->>'designation',''),80));
  insert into public.admin_notifications (kind, message, ref_user) values ('registration', 'New account request: ' || nm || ' (ID ' || eid || ')', new.id);
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

-- 5) RPCs
create or replace function public.registration_available(p_employee_id text, p_email text) returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'employee_id_free', not exists (select 1 from public.profiles where lower(employee_id) = lower(trim(p_employee_id))),
    'email_free',       not exists (select 1 from public.profiles where lower(email) = lower(trim(p_email)))) $$;

create or replace function public.my_access() returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object('status', p.status, 'role', r.role, 'name', p.employee_name, 'employee_id', p.employee_id, 'permissions', r.permissions, 'note', p.review_note)
  from public.profiles p join public.user_roles r on r.user_id = p.id where p.id = auth.uid() $$;

create or replace function public.admin_overview() returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  return jsonb_build_object(
    'users', coalesce((select jsonb_agg(jsonb_build_object('id',p.id,'name',p.employee_name,'employee_id',p.employee_id,'email',p.email,'mobile',p.mobile,'department',p.department,'designation',p.designation,'status',p.status,'role',r.role,'permissions',r.permissions,'requested_at',p.requested_at,'reviewed_at',p.reviewed_at,'note',p.review_note) order by p.requested_at desc)
              from public.profiles p join public.user_roles r on r.user_id = p.id), '[]'::jsonb),
    'unread', (select count(*) from public.admin_notifications where read_at is null));
end $$;

create or replace function public.admin_review_request(p_user uuid, p_decision text, p_note text default null) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_decision not in ('approve','reject') then raise exception 'bad decision'; end if;
  if p_user = auth.uid() then raise exception 'cannot review yourself'; end if;
  update public.profiles set status = case when p_decision = 'approve' then 'approved' else 'rejected' end,
         reviewed_by = auth.uid(), reviewed_at = now(), review_note = left(p_note, 300)
   where id = p_user and status in ('pending','rejected');
  if not found then raise exception 'request not pending'; end if;
  update public.user_registration_requests set status = case when p_decision = 'approve' then 'approved' else 'rejected' end,
         reviewed_by = auth.uid(), reviewed_at = now(), review_note = left(p_note, 300) where user_id = p_user and status in ('pending','rejected');
  update public.admin_notifications set read_at = now() where ref_user = p_user and read_at is null;
end $$;

create or replace function public.admin_set_status(p_user uuid, p_status text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_status not in ('approved','deactivated','pending') then raise exception 'bad status'; end if;
  if p_user = auth.uid() or exists (select 1 from public.user_roles where user_id = p_user and role = 'super_admin') then raise exception 'cannot change the super admin'; end if;
  update public.profiles set status = p_status, reviewed_by = auth.uid(), reviewed_at = now() where id = p_user;
end $$;

create or replace function public.admin_set_role(p_user uuid, p_role text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_super_admin() then raise exception 'forbidden'; end if;
  if p_role not in ('admin','employee') then raise exception 'role not assignable'; end if;
  if p_user = auth.uid() or exists (select 1 from public.user_roles where user_id = p_user and role = 'super_admin') then raise exception 'cannot change the super admin'; end if;
  update public.user_roles set role = p_role, updated_by = auth.uid(), updated_at = now() where user_id = p_user;
end $$;

create or replace function public.admin_set_permissions(p_user uuid, p_perms jsonb) returns void language plpgsql security definer set search_path = public as $$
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
end $$;

create or replace function public.admin_mark_read() returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin_user() then raise exception 'forbidden'; end if;
  update public.admin_notifications set read_at = now() where read_at is null;
end $$;

-- 6) FIRST SUPER ADMIN: runs ONLY from the Supabase SQL Editor (never callable from the website)
create or replace function public.bootstrap_super_admin(p_email text) returns text language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if exists (select 1 from public.user_roles where role = 'super_admin') then raise exception 'a super admin already exists - bootstrap is locked'; end if;
  select id into uid from auth.users where lower(email) = lower(trim(p_email));
  if uid is null then raise exception 'register this email on the website first, then run this again'; end if;
  update public.user_roles set role = 'super_admin', updated_at = now() where user_id = uid;
  update public.profiles set status = 'approved', reviewed_at = now(), review_note = 'First super admin' where id = uid;
  return 'OK: ' || p_email || ' is now SUPER ADMIN';
end $$;

-- 7) RLS: read-only for clients; ALL changes go through the functions above
alter table public.profiles enable row level security;
alter table public.user_roles enable row level security;
alter table public.user_registration_requests enable row level security;
alter table public.admin_notifications enable row level security;
drop policy if exists p_profiles_sel on public.profiles; drop policy if exists p_roles_sel on public.user_roles;
drop policy if exists p_req_sel on public.user_registration_requests; drop policy if exists p_notif_sel on public.admin_notifications;
create policy p_profiles_sel on public.profiles for select to authenticated using (id = auth.uid() or public.is_admin_user());
create policy p_roles_sel on public.user_roles for select to authenticated using (user_id = auth.uid() or public.is_admin_user());
create policy p_req_sel on public.user_registration_requests for select to authenticated using (public.is_admin_user());
create policy p_notif_sel on public.admin_notifications for select to authenticated using (public.is_admin_user());
revoke all on public.profiles, public.user_roles, public.user_registration_requests, public.admin_notifications from anon, authenticated;
grant select on public.profiles, public.user_roles, public.user_registration_requests, public.admin_notifications to authenticated;
revoke all on function public.bootstrap_super_admin(text) from public, anon, authenticated;
revoke all on function public.handle_new_user() from public, anon, authenticated;
do $$ declare f text; begin
  foreach f in array array['is_active_user()','is_admin_user()','is_super_admin()','can_write(text,text)','my_access()','admin_overview()','admin_review_request(uuid,text,text)','admin_set_status(uuid,text)','admin_set_role(uuid,text)','admin_set_permissions(uuid,jsonb)','admin_mark_read()','registration_available(text,text)'] loop
    execute 'revoke all on function public.' || f || ' from public, anon';
    execute 'grant execute on function public.' || f || ' to authenticated';
  end loop;
  execute 'grant execute on function public.registration_available(text,text) to anon';
end $$;

-- 8) realtime for the admin panel
alter table public.profiles replica identity full;
alter table public.admin_notifications replica identity full;
do $$ begin alter publication supabase_realtime add table public.profiles; exception when duplicate_object then null; end $$;
do $$ begin alter publication supabase_realtime add table public.admin_notifications; exception when duplicate_object then null; end $$;
