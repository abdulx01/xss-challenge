(function () {
  var year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  var ticker = document.getElementById('ticker');
  window.NexusLive = {
    render: function (items) {
      if (!ticker) return;
      ticker.innerHTML = '';
      items.slice(-4).forEach(function (item) {
        var row = document.createElement('div');
        row.className = 'ticker-row';
        var who = document.createElement('span');
        who.className = 'ticker-name';
        who.textContent = item[0];
        var what = document.createElement('span');
        what.className = 'ticker-text';
        what.textContent = item[1];
        row.appendChild(who);
        row.appendChild(what);
        ticker.appendChild(row);
      });
    }
  };

  function loadLive() {
    var s = document.createElement('script');
    s.src = '/api/live-comments.js?poll=' + Date.now();
    document.head.appendChild(s);
    setTimeout(function () { if (s.parentNode) s.parentNode.removeChild(s); }, 8000);
  }

  loadLive();
  setInterval(loadLive, 5000);

  var form = document.getElementById('post-form');
  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var name = document.getElementById('f-name').value;
      var text = document.getElementById('f-text').value;
      fetch('/api/comments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name, text: text })
      }).then(function () {
        document.getElementById('f-text').value = '';
        loadLive();
      });
    });
  }
})();
