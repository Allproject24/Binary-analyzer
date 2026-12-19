import './style.css';
import { AppRouter } from './core/router';

/**
 * Keep the app exactly as tall as the visible viewport so the bottom navigation never
 * slides under the browser/system bars (100vh/100dvh differ between Chrome, WebView, PWA).
 */
function syncViewportHeight(): void {
  const vv = window.visualViewport;
  const h = Math.round(vv ? vv.height * vv.scale : window.innerHeight);
  const root = document.documentElement;
  root.style.setProperty('--app-h', `${h}px`);
  const keyboardOpen = window.innerHeight > 0 && h < window.innerHeight * 0.75;
  root.classList.toggle('kb-open', keyboardOpen);
}

syncViewportHeight();
window.addEventListener('resize', syncViewportHeight);
window.addEventListener('orientationchange', syncViewportHeight);
window.visualViewport?.addEventListener('resize', syncViewportHeight);

const appRoot = document.getElementById('app');
if (appRoot) {
  new AppRouter(appRoot);
}
