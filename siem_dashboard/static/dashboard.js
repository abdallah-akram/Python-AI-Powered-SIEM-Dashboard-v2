// Live-page auto-refresh: polls /api/stats (auth required) every 15s and
// updates the headline numbers in place. Charts/tables refresh on reload;
// the indicator always says whether polling is live or paused.
(function () {
  var toggle = document.getElementById('autorefresh-toggle');
  var indicator = document.getElementById('live-indicator');
  var liveText = document.getElementById('live-text');
  var updated = document.getElementById('stats-updated');
  if (!toggle || !indicator) return;
  var timer = null;
  var stream = null;
  var windowParam = new URLSearchParams(window.location.search).get('window') || '24h';

  function setLive(on) {
    indicator.classList.toggle('live', on);
    indicator.classList.toggle('paused', !on);
    liveText.textContent = on ? 'Live · polling 15s' : 'Paused';
    toggle.textContent = 'Auto-refresh: ' + (on ? 'on' : 'off');
    toggle.setAttribute('aria-pressed', on ? 'true' : 'false');
  }

  function poll() {
    fetch('/api/stats?window=' + encodeURIComponent(windowParam), {
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' }
    }).then(function (resp) {
      if (!resp.ok) throw new Error('stats ' + resp.status);
      return resp.json();
    }).then(function (data) {
      var values = {
        events: data.events,
        open_incidents: data.open_incidents,
        risk: data.risk && data.risk.score,
        events_per_min: data.ingest && data.ingest.events_per_min
      };
      Object.keys(values).forEach(function (key) {
        if (values[key] === undefined || values[key] === null) return;
        document.querySelectorAll('[data-live="' + key + '"]').forEach(function (el) {
          el.textContent = values[key];
        });
      });
      if (updated && data.generated_at) updated.textContent = data.generated_at;
    }).catch(function () {
      setLive(false);
      if (timer) { clearInterval(timer); timer = null; }
      liveText.textContent = 'Paused · poll failed';
    });
  }

  function startStream() {
    if (!window.EventSource || stream) return;
    stream = new EventSource('/api/stream');
    stream.addEventListener('snapshot', function () {
      liveText.textContent = 'Live · stream connected';
    });
    stream.addEventListener('update', function (ev) {
      try {
        var data = JSON.parse(ev.data);
        var snap = data.snapshot || {};
        var values = { events: snap.events,
                       open_incidents: snap.open_incidents };
        Object.keys(values).forEach(function (key) {
          if (values[key] === undefined) return;
          document.querySelectorAll('[data-live="' + key + '"]')
            .forEach(function (el) { el.textContent = values[key]; });
        });
        liveText.textContent = 'Live · stream connected';
      } catch (e) { /* malformed frame: keep polling fallback */ }
    });
    stream.onerror = function () {
      // Visible disconnect state; polling continues as fallback and
      // EventSource retries on its own.
      liveText.textContent = 'Stream disconnected · polling fallback';
      indicator.classList.add('paused');
      indicator.classList.remove('live');
    };
  }

  toggle.addEventListener('click', function () {
    if (timer) {
      clearInterval(timer);
      timer = null;
      if (stream) { stream.close(); stream = null; }
      setLive(false);
    } else {
      setLive(true);
      poll();
      timer = setInterval(poll, 15000);
      startStream();
    }
  });
  setLive(false);
})();
