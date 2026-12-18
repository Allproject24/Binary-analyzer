import './style.css';
import { ElfAnalyzerApp } from './ui/app';

const appRoot = document.getElementById('app');
if (appRoot) {
  new ElfAnalyzerApp(appRoot);
}
