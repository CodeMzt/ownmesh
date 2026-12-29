import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/tokens.css';
import '@/styles/base.css';
import '@/styles/components.css';
import '@/styles/shell.css';
import App from '@/app/App';
import { preloadRoute } from '@/app/router';
import { detectLocale, ensureCatalog, I18nProvider, readStoredLocale } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { RuntimeProvider } from '@/app/providers/runtime';

const initialLocale = detectLocale(readStoredLocale());

async function boot(): Promise<void> {
  // Fetch the requested login UI alongside locale and session resolution.
  if (window.location.pathname === '/login') void preloadRoute('/login');
  // Load the active locale catalog before first paint so zh-CN users never see English keys.
  try {
    await ensureCatalog(initialLocale);
  } catch {
    /* fall back to English strings if the lazy catalog chunk cannot be loaded */
  }
  const container = document.getElementById('root');
  if (!container) return;
  createRoot(container).render(
    <StrictMode>
      <I18nProvider initialLocale={initialLocale}>
        <ThemeProvider>
          <RuntimeProvider>
            <App />
          </RuntimeProvider>
        </ThemeProvider>
      </I18nProvider>
    </StrictMode>,
  );
}

void boot();
