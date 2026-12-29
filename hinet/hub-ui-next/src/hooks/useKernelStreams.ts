import { useCallback, useEffect, useRef, useState } from 'react';
import type { LogEntry, TrafficPoint } from '../types/hinet';

export type WsStatus = 'connecting' | 'connected' | 'reconnecting' | 'disconnected';

interface UseKernelStreamsOptions {
  wsBaseUrl?: string;
  secret?: string;
  logsPaused: boolean;
  isDiagnosticsActive: boolean;
}

export function useKernelStreams({
  wsBaseUrl,
  secret,
  logsPaused,
  isDiagnosticsActive,
}: UseKernelStreamsOptions) {
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>([]);
  const [latestRate, setLatestRate] = useState<{ up: number; down: number }>({ up: 0, down: 0 });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [unreadErrors, setUnreadErrors] = useState(0);
  const [wsStatus, setWsStatus] = useState<WsStatus>('disconnected');

  const pausedRef = useRef(logsPaused);
  pausedRef.current = logsPaused;

  const diagActiveRef = useRef(isDiagnosticsActive);
  diagActiveRef.current = isDiagnosticsActive;

  const logIdRef = useRef(1);

  // 进入诊断/日志页时自动清零未读错误角标
  useEffect(() => {
    if (isDiagnosticsActive) {
      setUnreadErrors(0);
    }
  }, [isDiagnosticsActive]);

  const clearLogs = useCallback(() => {
    setLogs([]);
    setUnreadErrors(0);
  }, []);

  useEffect(() => {
    if (!wsBaseUrl) {
      setWsStatus('disconnected');
      return;
    }

    let disposed = false;
    let trafficWs: WebSocket | null = null;
    let logsWs: WebSocket | null = null;
    let trafficRetry = 0;
    let logsRetry = 0;
    let trafficTimer: number | null = null;
    let logsTimer: number | null = null;

    const buildUrl = (path: string, extra?: string) => {
      const qs: string[] = [];
      if (extra) qs.push(extra);
      if (secret) qs.push(`token=${encodeURIComponent(secret)}`);
      return `${wsBaseUrl}${path}${qs.length ? `?${qs.join('&')}` : ''}`;
    };

    const connectTraffic = () => {
      if (disposed) return;
      try {
        trafficWs = new WebSocket(buildUrl('/traffic'));
        trafficWs.onopen = () => {
          trafficRetry = 0;
        };
        trafficWs.onmessage = (ev) => {
          try {
            const d = JSON.parse(String(ev.data)) as { up?: number; down?: number };
            const up = Number(d.up) || 0;
            const down = Number(d.down) || 0;
            setLatestRate({ up, down });
            setTrafficHistory((prev) => {
              const next = [...prev, { ts: Date.now(), up, down }];
              return next.length > 60 ? next.slice(-60) : next;
            });
          } catch {}
        };
        trafficWs.onclose = () => {
          if (disposed) return;
          const delay = Math.min(15000, 1000 * Math.pow(2, trafficRetry));
          trafficRetry += 1;
          trafficTimer = window.setTimeout(connectTraffic, delay);
        };
        trafficWs.onerror = () => {
          trafficWs?.close();
        };
      } catch {
        const delay = Math.min(15000, 1000 * Math.pow(2, trafficRetry));
        trafficRetry += 1;
        trafficTimer = window.setTimeout(connectTraffic, delay);
      }
    };

    const connectLogs = () => {
      if (disposed) return;
      setWsStatus(logsRetry === 0 ? 'connecting' : 'reconnecting');
      try {
        logsWs = new WebSocket(buildUrl('/logs', 'level=info'));
        logsWs.onopen = () => {
          logsRetry = 0;
          setWsStatus('connected');
        };
        logsWs.onmessage = (ev) => {
          if (pausedRef.current) return;
          try {
            const d = JSON.parse(String(ev.data)) as { type?: string; payload?: string };
            const entry: LogEntry = {
              id: logIdRef.current++,
              ts: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
              type: d.type || 'info',
              payload: String(d.payload || ''),
            };
            setLogs((prev) => {
              const next = [...prev, entry];
              return next.length > 400 ? next.slice(-400) : next;
            });
            if ((entry.type === 'error' || entry.type === 'warning') && !diagActiveRef.current) {
              setUnreadErrors((n) => n + 1);
            }
          } catch {}
        };
        logsWs.onclose = () => {
          if (disposed) return;
          setWsStatus('reconnecting');
          const delay = Math.min(15000, 1000 * Math.pow(2, logsRetry));
          logsRetry += 1;
          logsTimer = window.setTimeout(connectLogs, delay);
        };
        logsWs.onerror = () => {
          logsWs?.close();
        };
      } catch {
        setWsStatus('reconnecting');
        const delay = Math.min(15000, 1000 * Math.pow(2, logsRetry));
        logsRetry += 1;
        logsTimer = window.setTimeout(connectLogs, delay);
      }
    };

    connectTraffic();
    connectLogs();

    return () => {
      disposed = true;
      if (trafficTimer) window.clearTimeout(trafficTimer);
      if (logsTimer) window.clearTimeout(logsTimer);
      trafficWs?.close();
      logsWs?.close();
    };
  }, [wsBaseUrl, secret]);

  return {
    trafficHistory,
    latestRate,
    logs,
    unreadErrors,
    wsStatus,
    clearLogs,
  };
}
