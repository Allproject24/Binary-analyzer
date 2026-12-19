import './style.css';
import { ElfAnalyzerApp } from './ui/app';

/**
 * Keep the app exactly as tall as the visible viewport so the bottom navigation never
 * slides under the browser/system bars (100vh/100dvh differ between Chrome, WebView, PWA).
 */
function syncViewportHeight(): void {
  const vv = window.visualViewport;
  // visualViewport.height shrinks when the page is pinch-zoomed; multiply by scale so only
  // real shrinkage (soft keyboard) changes the app height, never zoom.
  const h = Math.round(vv ? vv.height * vv.scale : window.innerHeight);
  const root = document.documentElement;
  root.style.setProperty('--app-h', `${h}px`);
  // Soft keyboard open => hide the bottom nav so it does not float above the keyboard.
  const keyboardOpen = window.innerHeight > 0 && h < window.innerHeight * 0.75;
  root.classList.toggle('kb-open', keyboardOpen);
}

syncViewportHeight();
window.addEventListener('resize', syncViewportHeight);
window.addEventListener('orientationchange', syncViewportHeight);
window.visualViewport?.addEventListener('resize', syncViewportHeight);

const appRoot = document.getElementById('app');
if (appRoot) {
  new ElfAnalyzerApp(appRoot);
}
