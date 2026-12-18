// Live-page auto-refresh: polls /api/stats (auth required) at the
// server-configured interval (default 15s) and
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
  var params = new URLSearchParams(window.location.search);
  var windowParam = params.get('window') || '24h';
  var heatTz = params.get('heat_tz') || 'utc';
  var controlbar = document.querySelector('[data-refresh-seconds]');
  var refreshSeconds = parseInt(controlbar && controlbar.dataset.refreshSeconds, 10);
  if (!refreshSeconds || refreshSeconds < 5 || refreshSeconds > 300) refreshSeconds = 15;
  var localHeat = document.getElementById('heat-local');
  if (localHeat) {
    var offsetMinutes = -new Date().getTimezoneOffset();
    var sign = offsetMinutes >= 0 ? '+' : '-';
    var abs = Math.abs(offsetMinutes);
    var hh = String(Math.floor(abs / 60)).padStart(2, '0');
    var mm = String(abs % 60).padStart(2, '0');
    localHeat.href = '/?window=' + encodeURIComponent(windowParam) +
      '&heat_tz=' + encodeURIComponent(sign + hh + ':' + mm);
    localHeat.textContent = 'local time (UTC' + sign + hh + ':' + mm + ')';
  }

  function setLive(on) {
    indicator.classList.toggle('live', on);
    indicator.classList.toggle('paused', !on);
    liveText.textContent = on ? 'Live · polling ' + refreshSeconds + 's' : 'Paused';
    toggle.textContent = 'Auto-refresh: ' + (on ? 'on' : 'off');
    toggle.setAttribute('aria-pressed', on ? 'true' : 'false');
  }

  function poll() {
    indicator.setAttribute('aria-busy', 'true');
    fetch('/api/stats?window=' + encodeURIComponent(windowParam) + '&heat_tz=' + encodeURIComponent(heatTz), {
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
        critical_active: data.critical_active,
        active_incidents: data.active_incidents,
        ai_open: data.ai && data.ai.open,
        visibility_label: data.visibility && data.visibility.label,
        visibility_detail: data.visibility && data.visibility.detail,
        detection_label: data.detection_health && data.detection_health.label,
        events_per_min: data.ingest && data.ingest.events_per_min
      };
      Object.keys(values).forEach(function (key) {
        if (values[key] === undefined || values[key] === null) return;
        document.querySelectorAll('[data-live="' + key + '"]').forEach(function (el) {
          el.textContent = values[key];
        });
      });
      indicator.removeAttribute('aria-busy');
      if (updated && data.generated_at) updated.textContent = data.generated_at;
    }).catch(function () {
      indicator.removeAttribute('aria-busy');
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
      timer = setInterval(poll, refreshSeconds * 1000);
      startStream();
    }
  });
  setLive(false);
})();
