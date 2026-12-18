// Notification channel form: show only the selected kind's fields.
// Hidden fields are disabled so irrelevant secrets are not submitted.
// Server-side validation is unchanged and remains authoritative.
(function () {
  var kind = document.getElementById('channel-kind');
  if (!kind) return;
  var sections = document.querySelectorAll('.kind-fields[data-kind]');
  function update() {
    sections.forEach(function (section) {
      var active = section.dataset.kind === kind.value;
      section.hidden = !active;
      section.querySelectorAll('input, select, textarea').forEach(function (field) {
        field.disabled = !active;
      });
    });
  }
  kind.addEventListener('change', update);
  update();
})();
