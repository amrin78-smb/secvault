'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { signOut } from 'next-auth/react';
import { IconChevronDown, IconSettings, IconLogout } from '../icons';
import { ROLE_LABELS } from '../../lib/rbac';

// Header avatar + name/role dropdown (Settings link, Sign Out). Reuses the
// session already resolved server-side by app/(dashboard)/layout.js and
// passed down through Header — no client-side session fetch needed.
export default function UserMenu({ session }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    function onClickOutside(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false);
    }
    document.addEventListener('mousedown', onClickOutside);
    return () => document.removeEventListener('mousedown', onClickOutside);
  }, []);

  const userName = session?.user?.name || 'User';
  // ⛔ FAILS CLOSED. This was `|| 'admin'`, which DISPLAYED "admin" to a user
  // whose session carried no role at all — including the fail-closed null the
  // auth layer sets when the database is unreachable. A label is not a
  // permission, but telling someone they are an admin when the server thinks
  // they are nobody is the wrong direction to be wrong in.
  const role = session?.user?.role || null;
  const roleLabel = (role && ROLE_LABELS[role]) || 'No role';
  const userInitial = userName[0]?.toUpperCase() || 'U';

  return (
    <div ref={ref} style={{ position: 'relative' }}>
      {/* ⛔ AN EXPLICIT aria-label, BECAUSE THE NAME USED TO BE THE CHILDREN.
          The ident block below is `display: none` in the drawer shape (see
          globals.css: the header overflows below ~950px and the name and role
          are repeated inside the panel this button opens), and display:none
          removes a node from the accessibility tree as well as the page — so
          without this the button's accessible name on a phone would collapse
          to the single initial in the avatar. */}
      <button
        type="button"
        aria-label={`Account menu — ${userName}`}
        onClick={() => setOpen((o) => !o)}
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 10,
          background: open ? 'rgba(255,255,255,0.12)' : 'rgba(255,255,255,0.06)',
          border: '1px solid rgba(255,255,255,0.1)',
          borderRadius: 'var(--radius)',
          padding: '6px 12px 6px 6px',
          cursor: 'pointer',
          transition: 'background 0.15s',
        }}
        onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(255,255,255,0.12)')}
        onMouseLeave={(e) => {
          if (!open) e.currentTarget.style.background = 'rgba(255,255,255,0.06)';
        }}
      >
        <div
          style={{
            width: 34,
            height: 34,
            borderRadius: '50%',
            background: 'var(--primary)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            // ⛔ --btn-primary-fg, NOT '#fff'. White on the dark theme's
            // --primary (#22C1D6) is 2.17:1 — the failure globals.css's
            // SOLID-FILL BUTTON INK block was created for, on the avatar that
            // renders on every authenticated page.
            color: 'var(--btn-primary-fg)',
            fontWeight: 700,
            fontSize: 'var(--text-base)',
            flexShrink: 0,
            // ⛔ A HALF-DONE MIGRATION: THE FILL MOVED TO --primary AND THE
            // SHADOW TUNED TO THE OLD HUE DID NOT (fixed v2.228.12). This read
            // `rgba(200,16,46,0.4)` — #C8102E, the RETIRED shared-suite red
            // that --primary was before v2.87.0 pulled red back to danger only.
            // So a teal circle sat in a red halo on every authenticated page,
            // spending the product's one risk hue on an avatar.
            //
            // ⛔ NOT re-tinted to teal: the shell is dark in both themes and a
            // brand-hue glow under a brand-hue disc is decoration the palette
            // does not need. A neutral drop shadow lifts the disc off the bar
            // without claiming anything, and carries no theme-flipping token
            // onto a non-flipping ground.
            boxShadow: '0 2px 6px rgba(0,0,0,0.35)',
          }}
        >
          {userInitial}
        </div>
        <div className="um-ident" style={{ textAlign: 'left' }}>
          <div style={{ color: '#fff', fontSize: 'var(--text-base)', fontWeight: 600, lineHeight: 1.2 }}>
            {userName.split(' ')[0]}
          </div>
          <div style={{ color: 'rgba(255,255,255,0.45)', fontSize: 'var(--text-xs)', lineHeight: 1.2, textTransform: 'capitalize' }}>
            {roleLabel}
          </div>
        </div>
        <IconChevronDown
          width={12}
          height={12}
          style={{
            color: 'rgba(255,255,255,0.4)',
            transform: open ? 'rotate(180deg)' : 'none',
            transition: 'transform 0.2s',
            marginLeft: 2,
          }}
        />
      </button>

      {open && (
        <div
          style={{
            position: 'absolute',
            top: 'calc(100% + 8px)',
            right: 0,
            background: 'var(--bg-card)',
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius-sm)',
            boxShadow: 'var(--shadow-md)',
            minWidth: 200,
            overflow: 'hidden',
            zIndex: 999,
            animation: 'fadeIn 0.15s ease',
          }}
        >
          <div style={{ padding: '14px 16px', borderBottom: '1px solid var(--border-light)' }}>
            <div style={{ fontWeight: 600, fontSize: 'var(--text-md)', color: 'var(--text-primary)' }}>{userName}</div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginTop: 2, }}>{roleLabel}</div>
          </div>

          <div style={{ padding: '6px 0' }}>
            <Link
              href="/settings"
              onClick={() => setOpen(false)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 10,
                padding: '10px 16px',
                color: 'var(--text-secondary)',
                fontSize: 'var(--text-base)',
                fontWeight: 500,
                textDecoration: 'none',
                transition: 'background 0.1s',
              }}
              onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--surface-subtle)')}
              onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
            >
              <IconSettings width={16} height={16} style={{ color: 'var(--text-muted)' }} />
              Settings
            </Link>

            <div style={{ height: 1, background: 'var(--border-light)', margin: '4px 0' }} />

            <button
              type="button"
              onClick={() => signOut({ callbackUrl: '/login' })}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 10,
                padding: '10px 16px',
                width: '100%',
                color: 'var(--red)',
                fontSize: 'var(--text-base)',
                fontWeight: 500,
                background: 'none',
                border: 'none',
                cursor: 'pointer',
                textAlign: 'left',
                transition: 'background 0.1s',
              }}
              onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--tint-danger)')}
              onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
            >
              <IconLogout width={16} height={16} />
              Sign Out
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
