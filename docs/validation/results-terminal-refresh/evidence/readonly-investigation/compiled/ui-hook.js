"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.clearLoadCache = clearLoadCache;
exports.useLoad = useLoad;
const react_1 = require("react");
const loadCache = new Map();
const LOAD_CACHE_LIMIT = 120;
const LOAD_CACHE_FRESH_MS = 10_000;
const PERSISTED_LOAD_PATH = '/runs?summary=true';
const PERSISTED_LOAD_KEY = 'scan-platform:runs-cache';
const PERSISTED_LOAD_MAX_AGE_MS = 5 * 60_000;
const apiIdentities = new WeakMap();
let apiIdentitySequence = 0;
function apiIdentity(api) {
    let identity = apiIdentities.get(api);
    if (identity === undefined) {
        identity = ++apiIdentitySequence;
        apiIdentities.set(api, identity);
    }
    return identity;
}
function loadCacheKey(api, path) {
    return `${apiIdentity(api)}:${path}`;
}
function readCache(api, path) {
    if (!path)
        return undefined;
    const entry = loadCache.get(loadCacheKey(api, path));
    if (entry || path !== PERSISTED_LOAD_PATH)
        return entry;
    try {
        const persisted = JSON.parse(sessionStorage.getItem(PERSISTED_LOAD_KEY) || 'null');
        if (persisted && typeof persisted.at === 'number' && Date.now() - persisted.at < PERSISTED_LOAD_MAX_AGE_MS)
            return persisted;
    }
    catch { /* session storage may be unavailable */ }
    return undefined;
}
function writeCache(api, path, data) {
    const key = loadCacheKey(api, path);
    const entry = { data, at: Date.now() };
    loadCache.delete(key);
    loadCache.set(key, entry);
    while (loadCache.size > LOAD_CACHE_LIMIT) {
        const oldest = loadCache.keys().next().value;
        if (oldest === undefined)
            break;
        loadCache.delete(oldest);
    }
    if (path === PERSISTED_LOAD_PATH) {
        try {
            sessionStorage.setItem(PERSISTED_LOAD_KEY, JSON.stringify(entry));
        }
        catch { /* session storage may be unavailable */ }
    }
}
function clearLoadCache() {
    loadCache.clear();
    try {
        sessionStorage.removeItem(PERSISTED_LOAD_KEY);
    }
    catch { /* session storage may be unavailable */ }
}
const PageActiveContext = (0, react_1.createContext)(true);
function useLoad(api, path, interval = 0) {
    const active = (0, react_1.useContext)(PageActiveContext);
    const cached = readCache(api, path);
    const [state, setState] = (0, react_1.useState)(() => ({ path, data: cached?.data, error: '', loading: !!path && !cached }));
    const sequence = (0, react_1.useRef)(0);
    const activeRequest = (0, react_1.useRef)(null);
    const wasActive = (0, react_1.useRef)(active);
    const fetchData = (0, react_1.useCallback)(async (options) => {
        const target = path;
        if (!target) {
            setState(previous => previous.path === null ? previous : { path: null, error: '', loading: false });
            return;
        }
        const cachedValue = readCache(api, target);
        const seq = ++sequence.current;
        activeRequest.current?.abort();
        const controller = new AbortController();
        activeRequest.current = controller;
        setState(previous => {
            const data = previous.path === target ? previous.data : cachedValue?.data;
            return { path: target, data, error: '', loading: !options?.background || data === undefined };
        });
        try {
            const value = await api.request(target, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(90000)]) });
            if (controller.signal.aborted || seq !== sequence.current || api.signal.aborted)
                return;
            writeCache(api, target, value);
            if (seq === sequence.current)
                setState({ path: target, data: value, error: '', loading: false });
        }
        catch (reason) {
            if (seq === sequence.current && !controller.signal.aborted) {
                const message = reason instanceof Error ? reason.message : '加载失败';
                setState(previous => previous.path === target
                    ? { ...previous, error: message, loading: false }
                    : { path: target, data: cachedValue?.data, error: message, loading: false });
            }
        }
        finally {
            if (seq === sequence.current) {
                activeRequest.current = null;
                setState(previous => previous.loading ? { ...previous, loading: false } : previous);
            }
        }
    }, [api, path]);
    (0, react_1.useEffect)(() => {
        const cachedValue = readCache(api, path);
        setState(previous => previous.path === path
            ? { ...previous, data: previous.data ?? cachedValue?.data, error: '', loading: previous.data === undefined && !cachedValue }
            : { path, data: cachedValue?.data, error: '', loading: !!path && !cachedValue });
        if (path && (!cachedValue || Date.now() - cachedValue.at > LOAD_CACHE_FRESH_MS))
            void fetchData({ background: true });
        return () => { ++sequence.current; activeRequest.current?.abort(); activeRequest.current = null; };
    }, [api, path, fetchData]);
    (0, react_1.useEffect)(() => {
        if (active && !wasActive.current && path) {
            const cachedValue = readCache(api, path);
            if (!cachedValue || Date.now() - cachedValue.at > LOAD_CACHE_FRESH_MS)
                void fetchData({ background: true });
        }
        wasActive.current = active;
    }, [active, api, path, fetchData]);
    (0, react_1.useEffect)(() => {
        if (!path || !interval || !active)
            return;
        let stopped = false;
        let timer;
        const poll = async () => {
            if (!document.hidden && !activeRequest.current)
                await fetchData({ background: true });
            if (!stopped)
                timer = window.setTimeout(poll, interval);
        };
        timer = window.setTimeout(poll, interval);
        return () => { stopped = true; if (timer !== undefined)
            clearTimeout(timer); };
    }, [active, fetchData, interval, path]);
    const reload = (0, react_1.useCallback)(() => fetchData(), [fetchData]);
    const current = state.path === path;
    const visible = current ? state : undefined;
    const fallback = current ? undefined : readCache(api, path);
    return {
        data: visible ? visible.data : fallback?.data,
        error: visible ? visible.error : '',
        loading: visible ? visible.loading : !!path && !fallback,
        reload,
    };
}
