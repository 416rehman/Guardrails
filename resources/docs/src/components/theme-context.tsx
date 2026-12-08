// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type DocsThemeMode = "light" | "dark";

interface DocsThemeContextValue {
  theme: DocsThemeMode;
  setTheme: (next: DocsThemeMode) => void;
  toggleTheme: () => void;
}

const DocsThemeContext = createContext<DocsThemeContextValue>({
  theme: "light",
  setTheme: () => {},
  toggleTheme: () => {},
});

/** Synchronizes `html[data-theme]` and Tailwind `.dark` class without writing storage or cookies. */
export function applyDocumentTheme(mode: DocsThemeMode): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.setAttribute("data-theme", mode);
  root.classList.toggle("dark", mode === "dark");
}

export function DocsThemeProvider({
  initialTheme = "light",
  children,
}: {
  initialTheme?: DocsThemeMode;
  children: ReactNode;
}) {
  const [theme, setThemeState] = useState<DocsThemeMode>(initialTheme);

  const setTheme = useCallback((next: DocsThemeMode) => {
    setThemeState(next);
    applyDocumentTheme(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next: DocsThemeMode = prev === "dark" ? "light" : "dark";
      applyDocumentTheme(next);
      return next;
    });
  }, []);

  useEffect(() => {
    applyDocumentTheme(theme);
  }, [theme]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onSystemChange = (event: MediaQueryListEvent) => {
      setTheme(event.matches ? "dark" : "light");
    };
    mq.addEventListener("change", onSystemChange);
    return () => mq.removeEventListener("change", onSystemChange);
  }, [setTheme]);

  const value = useMemo(
    () => ({ theme, setTheme, toggleTheme }),
    [theme, setTheme, toggleTheme],
  );

  return <DocsThemeContext value={value}>{children}</DocsThemeContext>;
}

export function useDocsTheme(): DocsThemeContextValue {
  return useContext(DocsThemeContext);
}
