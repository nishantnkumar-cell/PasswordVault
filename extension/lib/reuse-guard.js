// Runs before lib/page-helper.js in the extension's isolated world. Decides
// when a password typed into a page is checked against the vault for reuse
// (a password saved for another site). Kept free of the DOM so it can be
// tested with `node --test`.
//
// A page must not be able to use the check to guess at saved passwords, so
// a check happens only:
// - after a real input event from the user (`isTrusted`: typing, pasting or
//   dropping), never after a page script's event or the extension's fill;
// - on the value read once, in that event's handler. This does not stop a
//   page from choosing the value: its own capture listener can run first
//   and change the field. The check is no guessing tool only because the
//   page can observe nothing that depends on the answer;
// - once the user stops typing for `debounceMs`, for at least `minLength`
//   characters, at most `maxPerPage` times per page and `minGapMs` apart.
// Nothing comes back: the background script shows any warning on the
// toolbar button, in the popup and in a notification, none of which the
// page can see.

(() => {
  const INPUT_TYPES = /^(insert|delete)/;

  function makeReuseGuard({ send, setTimer = setTimeout, clearTimer = clearTimeout, now = Date.now, debounceMs = 800, minGapMs = 3000, maxPerPage = 5, minLength = 6 }) {
    let timer = null;
    let checks = 0;
    let lastAt = -Infinity;
    return function onInput(event, field) {
      if (!event || event.isTrusted !== true) return;
      if (typeof event.inputType === "string" && !INPUT_TYPES.test(event.inputType)) return;
      // The only read of the field: here, in the trusted event's handler.
      // (A page listener that ran first may already have changed it.)
      const typed = field.value;
      if (timer !== null) clearTimer(timer);
      timer = null;
      if (typeof typed !== "string" || typed.length < minLength) return;
      const fire = () => {
        timer = null;
        if (checks >= maxPerPage) return;
        // Too soon after the last check: try again when the gap is over.
        const wait = lastAt + minGapMs - now();
        if (wait > 0) {
          timer = setTimer(fire, wait);
          return;
        }
        checks += 1;
        lastAt = now();
        send(typed);
      };
      timer = setTimer(fire, debounceMs);
    };
  }

  globalThis.__secretVaultReuse = { makeReuseGuard };
})();
