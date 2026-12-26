/**
 * Reports uncaught JavaScript errors of this page to the site itself (browser_errors.php).
 * The connector checks each report against the real file before it uses it.
 */
(function (w) {
  var cfg = w.PATCHERLY_BROWSER_ERRORS;
  if (!cfg || !w.FormData || !w.navigator.sendBeacon) return;
  var sent = {};
  var left = 5;

  function report(err, url, line, column) {
    var isError = err && typeof err === 'object' && err.message;
    // "Script error." from another domain has no file, a rejected plain value has no stack.
    if (!url && !(isError && err.stack)) return;
    var data = {
      action: 'patcherly_browser_error',
      token: cfg.token,
      name: isError ? err.name : '',
      message: isError ? err.message : String(err),
      stack: isError && err.stack ? String(err.stack).slice(0, 8000) : '',
      url: url || '',
      line: line || 0,
      column: column || 0
    };
    var key = data.message + data.stack + data.url + data.line;
    if (sent[key] || left < 1) return;
    sent[key] = true;
    left--;
    var form = new w.FormData();
    for (var name in data) form.append(name, data[name]);
    w.navigator.sendBeacon(cfg.url, form);
  }

  w.addEventListener('error', function (e) {
    report(e.error || e.message, e.filename, e.lineno, e.colno);
  });
  w.addEventListener('unhandledrejection', function (e) {
    report(e.reason);
  });
})(window);
