// Pre-paint bootstrap: applies persisted theme + locale before first paint.
// Reads only non-secret UI preferences from localStorage.
(function () {
  try {
    var pref = localStorage.getItem('ownmesh.theme') || 'system';
    var dark = pref === 'dark' || (pref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    var rt = window.matchMedia && window.matchMedia('(prefers-reduced-transparency: reduce)').matches;
    if (rt) document.documentElement.setAttribute('data-reduced-transparency', 'true');
    var loc = localStorage.getItem('ownmesh.locale');
    if (!loc) {
      var langs = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || 'en']);
      loc = String(langs[0] || 'en').toLowerCase().indexOf('zh') === 0 ? 'zh-CN' : 'en';
    }
    if (loc !== 'zh-CN') loc = 'en';
    document.documentElement.setAttribute('lang', loc);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();
