# SHPV CONTROL sidebar upgrade - what to deploy
Database: ALREADY updated (audit log + admin-only targets). Nothing to run.
GitHub: upload ONLY the new `index.html` (replace the old one; same name). Other files are unchanged.
Then open the site on your phone, pull to refresh (or close and reopen the tab) and you should see the SHPV CONTROL menu.
Menu pages: Live Dashboard, Production Entry, Today's Reports, Historical Reports, Station Performance, Downtime Analysis, Plan vs Actual, Reports & Downloads, User Management*, Settings*, Audit Log*, Logout.  (* Admin / Super Admin only)
Security note: the admin-only rules for Settings (targets) are enforced by the database only after the final lock-down script (auth_phase2_lockdown.sql) is applied. User Management and Audit Log data are already protected server-side.
