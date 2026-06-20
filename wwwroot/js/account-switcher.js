(function () {
  'use strict';

  // One shared channel name for all tabs on this origin.
  let channel;
  try {
    channel = new BroadcastChannel('account-switcher');
  } catch {
    return; // Graceful degradation for environments that block the API
  }

  // ── Toast with countdown ──────────────────────────────────────────────────

  let countdownTimer = null;

  function showSwitchToast(name, email) {
    const toastEl     = document.getElementById('accountSwitchToast');
    const messageEl   = document.getElementById('accountSwitchToastMessage');
    const countdownEl = document.getElementById('accountSwitchCountdown');
    const okBtn       = document.getElementById('accountSwitchOkBtn');
    if (!toastEl || !messageEl || !countdownEl || !okBtn) return;

    // Set message text
    messageEl.textContent = 'Account switched to ' + (name || 'another account') +
                            (email ? ' (' + email + ')' : '') + '.';

    // Reset and start 20-second countdown
    let seconds = 20;
    countdownEl.textContent = seconds;

    if (countdownTimer) clearInterval(countdownTimer);

    countdownTimer = setInterval(function () {
      seconds -= 1;
      countdownEl.textContent = seconds;
      if (seconds <= 0) {
        clearInterval(countdownTimer);
        window.location.reload();
      }
    }, 1000);

    // "Reload Now" button — reload immediately
    okBtn.onclick = function () {
      clearInterval(countdownTimer);
      window.location.reload();
    };

    // If the user dismisses the toast via the × button, cancel the countdown
    toastEl.addEventListener('hidden.bs.toast', function () {
      clearInterval(countdownTimer);
    }, { once: true });

    bootstrap.Toast.getOrCreateInstance(toastEl).show();
  }

  // ── Receive: other tabs broadcast a switch → show toast with countdown ────

  channel.onmessage = function (e) {
    if (e.data?.type !== 'ACCOUNT_SWITCHED') return;
    showSwitchToast(e.data.name, e.data.email);
  };

  // ── Send: user clicks a [data-switch-pid] button in this tab ─────────────

  document.addEventListener('click', async function (e) {
    const btn = e.target.closest('[data-switch-pid]');
    if (!btn) return;
    e.preventDefault();

    btn.disabled = true;

    const pid   = btn.dataset.switchPid;
    const name  = btn.dataset.switchName  || '';
    const email = btn.dataset.switchEmail || '';

    try {
      const resp = await fetch('/Account/SwitchAccount?personId=' + encodeURIComponent(pid), {
        credentials: 'same-origin',
        headers: { 'X-Requested-With': 'XMLHttpRequest' }
      });

      if (!resp.ok) {
        console.error('[AccountSwitcher] Switch failed —', resp.status);
        btn.disabled = false;
        return;
      }

      // Notify every other open tab before navigating away.
      channel.postMessage({ type: 'ACCOUNT_SWITCHED', name: name, email: email });
      window.location.href = '/';

    } catch (err) {
      console.error('[AccountSwitcher]', err);
      btn.disabled = false;
    }
  });

}());
