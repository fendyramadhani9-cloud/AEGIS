import { useCallback } from 'react';
import { usePrefs, type LangPref } from './preferences';

export function useI18n() {
  const { prefs, update } = usePrefs();
  const lang: LangPref = prefs.lang ?? 'id';

  const tr = useCallback(
    (en: string, id: string) => (lang === 'id' ? id : en),
    [lang],
  );

  const setLang = useCallback(
    (next: LangPref) => update({ lang: next }),
    [update],
  );

  return { lang, tr, setLang };
}
