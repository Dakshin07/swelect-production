# Test report - bug fix + premium dashboard + data management
Real Supabase database (every test rolled back; no test data left): 23 checks PASS
- Employee cannot call any clear/reset function, cannot soft-delete rows directly (RLS), cannot read user details.
- Normal Admin: can read user details, clear one entry / one station (+shift) / one date; CANNOT reset all.
- Clear entry: only that entry. Clear station: other stations and other dates untouched. Clear date: other dates untouched.
- Clearing a non-existent entry returns an error (no fake success). Cleared rows are kept (soft delete, payload preserved) and disappear from the public feed.
- Super Admin Reset: wrong / empty phrase refused; exact phrase "RESET ALL DATA" clears all production rows, writes the audit log, creates a full backup table first; user accounts, roles, targets/settings intact.
- A stale device cannot resurrect cleared data (version guard).
Browser (simulated desktop + phones, stand-in server): 174 checks PASS
- User Access: every user row opened individually shows the correct name/email/ID/role; Back works (button and browser Back); permissions saved and confirmed from the database; double-click saves once; refresh stays on the same user; invalid id handled; employee blocked; normal Admin read-only.
- Live Dashboard: exactly the 7 stages in order, no other stations; zero + message for empty dates; date picker, Previous, Next, Today, Shift A/B/C; historical dates show only their own saved data; no double counting; new entries appear live without refresh.
- Plan vs Actual: all requested columns/blocks from the selected date+shift.
- Data Management: employee blocked; normal Admin has no reset; Super Admin entry/station/date clears; failed server call shows FAILED, never success; reset requires the exact phrase; users intact; new entries work after reset and appear live.
- Regression: sync 31, login/approval 27, navigation 36, public dashboard 27 PASS.
NOT verified: real Android phones, the deployed GitHub site, real Supabase Auth + Realtime over the internet, your Plan vs Actual image (not received).
