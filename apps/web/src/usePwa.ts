import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

declare global {
  interface Navigator {
    standalone?: boolean;
    setAppBadge?: (contents?: number) => Promise<void>;
    clearAppBadge?: () => Promise<void>;
  }
}

export interface PwaState {
  isInstalled: boolean;
  canPromptInstall: boolean;
  isIosInstallable: boolean;
  isOnline: boolean;
  swRegistered: boolean;
  updateAvailable: boolean;
  triggerInstall: () => Promise<'accepted' | 'dismissed' | 'unavailable'>;
  applyUpdate: () => void;
  syncAppBadge: (pendingCount: number) => void;
  getSwRegistration: () => Promise<ServiceWorkerRegistration | null>;
}

function detectStandalone(): boolean {
  if (typeof window === 'undefined') return false;
  return (
    window.matchMedia('(display-mode: standalone)').matches ||
    window.matchMedia('(display-mode: window-controls-overlay)').matches ||
    window.navigator.standalone === true
  );
}

function detectIosSafari(): boolean {
  if (typeof navigator === 'undefined') return false;
  const ua = navigator.userAgent;
  const isIos = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const isWebkit = /WebKit/.test(ua) && !/CriOS|FxiOS|EdgiOS/.test(ua);
  return isIos && isWebkit;
}

export function usePwa(): PwaState {
  const deferredPromptRef = useRef<BeforeInstallPromptEvent | null>(null);
  const waitingWorkerRef = useRef<ServiceWorker | null>(null);
  const swRegRef = useRef<ServiceWorkerRegistration | null>(null);

  const [isInstalled, setIsInstalled] = useState<boolean>(() => detectStandalone());
  const [canPromptInstall, setCanPromptInstall] = useState<boolean>(false);
  const [isOnline, setIsOnline] = useState<boolean>(() => (typeof navigator !== 'undefined' ? navigator.onLine : true));
  const [swRegistered, setSwRegistered] = useState<boolean>(false);
  const [updateAvailable, setUpdateAvailable] = useState<boolean>(false);
  const isIosInstallable = !isInstalled && detectIosSafari();

  useEffect(() => {
    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      deferredPromptRef.current = e as BeforeInstallPromptEvent;
      setCanPromptInstall(true);
    };
    const onInstalled = () => {
      deferredPromptRef.current = null;
      setCanPromptInstall(false);
      setIsInstalled(true);
    };
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    const mq = window.matchMedia('(display-mode: standalone)');
    const onModeChange = () => setIsInstalled(detectStandalone());

    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    mq.addEventListener('change', onModeChange);

    let onControllerChange: (() => void) | undefined;
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker
        .register('/sw.js', { scope: '/' })
        .then((reg) => {
          swRegRef.current = reg;
          setSwRegistered(true);
          if (reg.waiting) {
            waitingWorkerRef.current = reg.waiting;
            setUpdateAvailable(true);
          }
          reg.addEventListener('updatefound', () => {
            const nw = reg.installing;
            if (!nw) return;
            nw.addEventListener('statechange', () => {
              if (nw.state === 'installed' && navigator.serviceWorker.controller) {
                waitingWorkerRef.current = nw;
                setUpdateAvailable(true);
              }
            });
          });
        })
        .catch(() => {});

      let hasController = Boolean(navigator.serviceWorker.controller);
      let refreshing = false;
      onControllerChange = () => {
        if (!hasController) {
          hasController = true;
          return;
        }
        if (!refreshing) {
          refreshing = true;
          window.location.reload();
        }
      };
      navigator.serviceWorker.addEventListener('controllerchange', onControllerChange);
    }

    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      mq.removeEventListener('change', onModeChange);
      if ('serviceWorker' in navigator && onControllerChange) {
        navigator.serviceWorker.removeEventListener('controllerchange', onControllerChange);
      }
    };
  }, []);

  const triggerInstall = useCallback(async (): Promise<'accepted' | 'dismissed' | 'unavailable'> => {
    const promptEvent = deferredPromptRef.current;
    if (!promptEvent) return 'unavailable';
    await promptEvent.prompt();
    const { outcome } = await promptEvent.userChoice;
    deferredPromptRef.current = null;
    setCanPromptInstall(false);
    if (outcome === 'accepted') setIsInstalled(true);
    return outcome;
  }, []);

  const applyUpdate = useCallback(() => {
    if (waitingWorkerRef.current) {
      waitingWorkerRef.current.postMessage({ type: 'SKIP_WAITING' });
    } else {
      window.location.reload();
    }
  }, []);

  const syncAppBadge = useCallback((pendingCount: number) => {
    if (typeof navigator === 'undefined') return;
    if (pendingCount > 0 && typeof navigator.setAppBadge === 'function') {
      navigator.setAppBadge(pendingCount).catch(() => {});
    } else if (typeof navigator.clearAppBadge === 'function') {
      navigator.clearAppBadge().catch(() => {});
    }
  }, []);

  const getSwRegistration = useCallback(async (): Promise<ServiceWorkerRegistration | null> => {
    if (swRegRef.current) return swRegRef.current;
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return null;
    try {
      const existing = await navigator.serviceWorker.getRegistration();
      if (existing) {
        swRegRef.current = existing;
        return existing;
      }
      const ready = await Promise.race<ServiceWorkerRegistration | null>([
        navigator.serviceWorker.ready,
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2000)),
      ]);
      if (ready) swRegRef.current = ready;
      return ready;
    } catch {
      return null;
    }
  }, []);

  return useMemo(
    () => ({
      isInstalled,
      canPromptInstall,
      isIosInstallable,
      isOnline,
      swRegistered,
      updateAvailable,
      triggerInstall,
      applyUpdate,
      syncAppBadge,
      getSwRegistration,
    }),
    [
      isInstalled,
      canPromptInstall,
      isIosInstallable,
      isOnline,
      swRegistered,
      updateAvailable,
      triggerInstall,
      applyUpdate,
      syncAppBadge,
      getSwRegistration,
    ],
  );
}
