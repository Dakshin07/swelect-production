# SHPV login + admin approval – setup (Android + GitHub mobile website)

## Already done in your Supabase project (tested, production data untouched)
Tables profiles, user_roles, user_registration_requests, admin_notifications; approval functions; row-level security; realtime for the admin panel; a safety copy of your production rows (shpv_records_backup_pre_auth). Public access to production data is STILL on until the final step, so your current site keeps working during the upgrade.

## Your steps (one at a time)
1. GitHub → your repo → Add file → Upload files → upload the new `index.html` (and `config.js`) → Commit. (Same as before; replaces the old files.)
2. Supabase dashboard → Authentication → Sign In / Providers → Email → turn OFF "Confirm email" → Save. (Otherwise employees must also click an email link; approval is your gate.)
3. Supabase → Authentication → URL Configuration → Site URL = your GitHub Pages address → Save (needed for the Forgot Password link).
4. Open the website → Create New Account with YOUR email → Submit.
5. Make that account the SUPER ADMIN (one time): Supabase → SQL Editor → run
   `select public.bootstrap_super_admin('your@email.com');`
   It works only once, only from the SQL Editor, and only if no Super Admin exists. (Or tell me your email and I will run it.)
6. Log in on the website → you see "Admin Panel". Ask one employee to register; approve them; confirm they can log in.
7. Final lock: run `auth_phase2_lockdown.sql` (or ask me). After this, only approved users can read or write production data.

## Who can do what
- Super Admin (only one): approve/reject, activate/deactivate, change role (Admin/Employee), set permissions (enter data, edit, export, allowed stations), reset access.
- Admin: view the Admin Panel (read-only).
- Employee: use the dashboard according to permissions.
Permissions are enforced by the database, not just the screen.

## Honest limits
- Email notifications to you are NOT included: they need an email provider key and a server function. You get the live badge + banner in the Admin Panel instead.
- Login is by email (not Employee ID).
- Supabase's built-in email sender (password reset) is rate-limited; add your own SMTP in Supabase for heavy use.
- Data already on a phone's browser stays on that phone; the login hides the app on screen but does not erase local data.
- Passwords are managed by Supabase Auth; I never see them. Never share the service_role key.
