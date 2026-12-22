const english = document.documentElement.lang === 'en';
const label = (zh, en) => english ? en : zh;
const languageLink = document.querySelector('header .language');
function syncLanguageLink() {
  languageLink.hash = location.hash;
}
syncLanguageLink();
window.addEventListener('hashchange', syncLanguageLink);
