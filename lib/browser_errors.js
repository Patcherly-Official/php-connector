/**
 * Reports uncaught JavaScript errors of this page to the site itself (browser_errors.php).
 * The connector checks each report against the real file before it uses it.
 */
(function (w) {
  var cfg = w.PATCHERLY_BROWSER_ERRORS;
  var fetch = w.fetch;
  if (!cfg || !fetch || !w.FormData || !w.navigator.sendBeacon) return;
  var sent = {};
  var left = 5;
  var failed = [];

  /** CRC-32 of a file, as PHP's hash('crc32b') writes it. */
  function checksum(buffer) {
    var bytes = new w.Uint8Array(buffer);
    var crc = -1;
    for (var i = 0; i < bytes.length; i++) {
      crc ^= bytes[i];
      for (var bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return ('0000000' + (~crc >>> 0).toString(16)).slice(-8);
  }

  /** The site's own readable scripts in a stack, as the browser wrote their addresses. */
  function ownScripts(stack) {
    var own = {};
    (stack.match(/https?:\/\/[^\s()]+?(?=:\d+:\d+)/g) || []).forEach(function (url) {
      var path = url.split(/[?#]/)[0];
      if (url.split('/')[2] === w.location.host && /\.js$/.test(path) && !/\.min\.js$/.test(path)) own[url] = '';
    });
    return Object.keys(own).slice(0, 5);
  }

  function report(err, url, line, column) {
    var isError = err && typeof err === 'object' && err.message;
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
    var scripts = ownScripts(data.stack + '\n' + data.url + ':' + data.line + ':' + data.column);
    var key = data.message + data.stack + data.url + data.line;
    if (!scripts.length || sent[key] || left < 1) return;
    sent[key] = true;
    left--;
    // The copies this page ran, from the browser cache: the site compares them with its files.
    var files = {};
    w.Promise.all(scripts.map(function (script) {
      return fetch(script, { cache: 'force-cache' })
        .then(function (response) { return response.arrayBuffer(); })
        .then(function (buffer) { files[script] = checksum(buffer); })
        ['catch'](function () {});
    })).then(function () {
      data.files = JSON.stringify(files);
      data.failed = failed.join('\n');
      var form = new w.FormData();
      for (var name in data) form.append(name, data[name]);
      w.navigator.sendBeacon(cfg.url, form);
    });
  }

  // Capture phase: a script that did not load tells only its own tag.
  w.addEventListener('error', function (e) {
    var tag = e.target;
    if (tag && tag !== w) {
      if (tag.tagName === 'SCRIPT' && tag.src && failed.length < 10) failed.push(tag.src.split(/[?#]/)[0]);
      return;
    }
    report(e.error || e.message, e.filename, e.lineno, e.colno);
  }, true);
  w.addEventListener('unhandledrejection', function (e) {
    report(e.reason);
  });
})(window);
