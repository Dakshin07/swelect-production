# Test report - SHPV CONTROL sidebar upgrade
Automated browser tests (headless Chromium, desktop 1280x800 + phone 390x844, several simulated users) against a MOCK Supabase; database rules tested separately on the REAL Supabase project (rolled back).
- Navigation / roles / mobile drawer: 36/36 PASS (menu items per role, separate pages, highlight, titles + breadcrumbs, no reloads, refresh keeps page+login, back button, hash-URL redirect for employees, drawer open/close by hamburger, overlay and close icon, no horizontal scroll on 8 pages at 390px, Excel/PDF/WhatsApp from Reports page).
- Login / approval workflow: 27/27 PASS.
- Live multi-user sync + offline + conflicts + all 10 stations + exports: 31/31 PASS.
- Real database (earlier): 17 security rules PASS.
NOT verified: real phones, real Supabase Auth traffic from the deployed site, Audit Log with real data, the final lock-down (phase 2) on the live table.
