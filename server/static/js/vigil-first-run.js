/* ── Dashboard first-run checklist ───────────────────────────────────────────
   HTML: templates/pages/_dashboard.html (#first-run-card)
   API:  GET/POST /api/v1/instance/first-run/... — all admin-only.

   The card is server-rendered so it is visible before any fetch completes. The
   buttons mutate the same DOM in place, so a dismissal or a completed step does
   not wait for a page reload. */

function firstRunCard() {
  return document.getElementById('first-run-card');
}

function firstRunApply(payload) {
  const card = firstRunCard();
  if (!card) return;

  if (payload && payload.dismissed) {
    card.remove();
    return;
  }

  const steps = Array.isArray(payload && payload.steps) ? payload.steps : [];
  const done = steps.filter((step) => step && step.done).length;
  const progress = card.querySelector('.first-run-progress');
  if (progress) {
    progress.textContent = t('{done} of {total} done', {
      done,
      total: steps.length,
    });
  }

  steps.forEach((step) => {
    if (!step || !step.id) return;
    const row = card.querySelector(`.first-run-step[data-step="${step.id}"]`);
    if (!row) return;
    row.classList.toggle('is-done', !!step.done);
    if (step.id === 'review_rules' && step.done) {
      const button = row.querySelector('[data-act="firstRunReviewed"]');
      if (button) button.remove();
    }
  });

  if (steps.length && done === steps.length) card.remove();
}

async function firstRunPost(url) {
  if (!firstRunCard()) return;
  try {
    firstRunApply(await apiJson(url, { method: 'POST', body: '{}' }));
  } catch (err) {
    showToast(err && err.message ? err.message : t('Request failed'), 'error');
  }
}

function firstRunDismiss() {
  return firstRunPost('/api/v1/instance/first-run/dismiss/');
}

function firstRunReviewed() {
  return firstRunPost('/api/v1/instance/first-run/reviewed/');
}

function firstRunCopy(text) {
  copyText(text).then((ok) => showToast(
    ok ? t('Copied') : t('Copy failed'),
    ok ? 'success' : 'error',
  ));
}

function firstRunGo(target, ev) {
  if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();

  if (target === 'first_host') {
    if (typeof openEnrollWizard === 'function') openEnrollWizard();
    return;
  }

  if (target === 'alert_channel') {
    if (typeof navigateTo === 'function') navigateTo('settings');
    const item = document.querySelector('#settings-nav .settings-nav-item[data-pane="notifications"]');
    if (item) /** @type {HTMLElement} */ (item).click();
    return;
  }

  if (typeof navigateTo === 'function') navigateTo('alerts');
}
