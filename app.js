// =============================================================================
// Private Travel Planner — AES-256-GCM Encrypted Vault + Google Maps + Sheets Sync
// =============================================================================
(function () {
  const SESSION_KEY_STORAGE = 'trip_map_vault_key_v1';
  let cachedVault = null;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  async function fetchVault() {
    if (cachedVault) return cachedVault;
    const res = await fetch('./vault.enc.json?v=' + Date.now(), { cache: 'no-store' });
    if (!res.ok) throw new Error('암호화 데이터를 불러오지 못했습니다.');
    cachedVault = await res.json();
    return cachedVault;
  }

  async function deriveAesKeyFromPassword(password, saltBytes, iterations) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      true,
      ['decrypt']
    );
  }

  async function decryptWithAesKey(vault, aesKey) {
    const iv = b64ToBytes(vault.iv);
    const ct = b64ToBytes(vault.ct);
    const plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
    const dec = new TextDecoder();
    return JSON.parse(dec.decode(plainBuf));
  }

  function loadGoogleMapsApi(apiKey) {
    if (window.google && window.google.maps) {
      if (typeof window.initHojillandMap === 'function') window.initHojillandMap();
      return;
    }
    if (document.getElementById('gmaps-dynamic-sdk')) return;
    const s = document.createElement('script');
    s.id = 'gmaps-dynamic-sdk';
    s.async = true;
    s.defer = true;
    s.src = 'https://maps.googleapis.com/maps/api/js?key=' + encodeURIComponent(apiKey) + '&callback=initHojillandMap&language=ko&region=KR';
    s.onerror = function () {
      const banner = document.getElementById('map-error-banner');
      if (banner) banner.classList.remove('hidden');
    };
    document.head.appendChild(s);
  }

  function hydrateBrandAndLinks(meta) {
    document.title = meta.pageTitle || 'Travel Planner';
    const setText = (id, val) => { const el = document.getElementById(id); if (el && val) el.textContent = val; };
    const setHref = (id, val) => { const el = document.getElementById(id); if (el && val) el.href = val; };
    setText('brand-title', meta.brandTitle);
    setText('brand-sub', meta.brandSub);
    setText('tab-saved-label', '🩷 ' + (meta.savedLabel || '저장맵') + '·숙소');
    setText('subtab-somsik', '🩷 ' + (meta.savedLabel || '저장맵') + ' 저장 장소');
    setText('layer-saved', '🩷 ' + (meta.savedLabel || '저장맵') + ' 저장');
    setText('legend-saved-label', (meta.savedLabel || '저장맵') + '🩷');
    setHref('link-saved-maps', meta.savedMapsListUrl);
    setHref('link-map-error-maps', meta.savedMapsListUrl);
    setHref('link-gsheet', meta.spreadsheetUrl);
    const locSel = document.getElementById('tm-location');
    if (locSel && Array.isArray(meta.cellarLocations) && meta.cellarLocations.length) {
      locSel.innerHTML = meta.cellarLocations.map(loc => '<option value="' + loc + '">' + loc + '</option>').join('');
    }
  }

  function showUnlockedApp(payload) {
    hydrateBrandAndLinks(payload.meta);
    document.getElementById('lock-screen').classList.add('hidden');
    document.getElementById('app-shell').classList.remove('hidden');
    bootPlanner(payload.data, payload.meta);
    loadGoogleMapsApi(payload.meta.mapsApiKey);
  }

  async function initVaultGate() {
    const lockScreen = document.getElementById('lock-screen');
    const form = document.getElementById('lock-form');
    const input = document.getElementById('lock-password');
    const toggleBtn = document.getElementById('lock-toggle-vis');
    const rememberCb = document.getElementById('lock-remember-cb');
    const errEl = document.getElementById('lock-error');
    const submitBtn = document.getElementById('lock-submit');

    if (!window.crypto || !window.crypto.subtle) {
      errEl.textContent = '이 브라우저는 Web Crypto 암호화를 지원하지 않습니다. Safari 또는 Chrome에서 열어주세요.';
      errEl.classList.remove('hidden');
      submitBtn.disabled = true;
      return;
    }

    toggleBtn.addEventListener('click', () => {
      const isPwd = input.type === 'password';
      input.type = isPwd ? 'text' : 'password';
      toggleBtn.textContent = isPwd ? '🙈' : '👁️';
      input.focus();
    });

    // Try instant auto-unlock from remembered session key
    try {
      const savedKeyB64 = localStorage.getItem(SESSION_KEY_STORAGE);
      if (savedKeyB64) {
        submitBtn.disabled = true;
        submitBtn.textContent = '자동 로그인 중...';
        const vault = await fetchVault();
        const rawBytes = b64ToBytes(savedKeyB64);
        const aesKey = await window.crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM' }, false, ['decrypt']);
        const payload = await decryptWithAesKey(vault, aesKey);
        showUnlockedApp(payload);
        return;
      }
    } catch {
      try { localStorage.removeItem(SESSION_KEY_STORAGE); } catch {}
      submitBtn.disabled = false;
      submitBtn.textContent = '잠금 해제';
    }

    // Prefetch vault in background
    fetchVault().catch(() => {});

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pwd = input.value.trim();
      if (!pwd) return;
      errEl.classList.add('hidden');
      submitBtn.disabled = true;
      submitBtn.textContent = '복호화 중...';

      try {
        const vault = await fetchVault();
        const aesKey = await deriveAesKeyFromPassword(pwd, b64ToBytes(vault.salt), vault.iter || 600000);
        const payload = await decryptWithAesKey(vault, aesKey);

        if (rememberCb.checked) {
          try {
            const exported = await window.crypto.subtle.exportKey('raw', aesKey);
            localStorage.setItem(SESSION_KEY_STORAGE, bytesToB64(new Uint8Array(exported)));
          } catch {}
        } else {
          try { localStorage.removeItem(SESSION_KEY_STORAGE); } catch {}
        }

        input.value = '';
        showUnlockedApp(payload);
      } catch (err) {
        errEl.textContent = '비밀번호가 올바르지 않습니다. 다시 확인해 주세요.';
        errEl.classList.remove('hidden');
        input.classList.remove('shake');
        void input.offsetWidth;
        input.classList.add('shake');
        input.select();
        submitBtn.disabled = false;
        submitBtn.textContent = '잠금 해제';
      }
    });

    if (lockScreen && !lockScreen.classList.contains('hidden')) {
      setTimeout(() => { try { input.focus(); } catch {} }, 120);
    }
  }

  document.addEventListener('DOMContentLoaded', initVaultGate);

  function bootPlanner(VAULT_DATA, VAULT_META) {
    const SAVED_LABEL = VAULT_META.savedLabel || '저장맵';
    const SAVED_LIST_NAME = VAULT_META.savedListName || '저장 목록';
    const EXPORT_PREFIX = VAULT_META.exportFileName || 'travel_itinerary';
    const APPS_SCRIPT_URL = VAULT_META.appsScriptUrl || '';
    const API_TOKEN = VAULT_META.apiToken || '';
    const APPS_SCRIPT_CODE = VAULT_META.codeGs || '';

    const {
      WINERIES,
      STAYS,
      SAVED_PLACES,
      DAYS: DEFAULT_DAYS,
      REGIONAL_STRATEGIES,
      DEFAULT_CHECKLIST,
      REGION_PRESETS,
      OFFICIAL_WINE_GUIDES = {},
      WINE_COMPARISON = [],
      VARIETAL_PROFILES = [],
      EXPLORER_REGIONS = [],
      WINERY_WINE_LISTS = {}
    } = VAULT_DATA;

  const WINERY_BY_ID = Object.fromEntries(WINERIES.map(w => [w.id, w]));
  const BOTTLE_BY_ID = {};
  Object.entries(WINERY_WINE_LISTS).forEach(([wineryId, cat]) => {
    const w = WINERY_BY_ID[wineryId];
    (cat.wines || []).forEach(bottle => {
      BOTTLE_BY_ID[bottle.id] = {
        bottle,
        wineryId,
        wineryName: w ? w.name : wineryId,
        region: w ? w.region : '',
        website: cat.website || ''
      };
    });
  });

  const STORAGE_KEY = 'trip_map_planner_state_v13';
  const PREV_STORAGE_KEY = 'trip_map_planner_state_v12';

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function loadSaved() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) return JSON.parse(raw);
      const prevRaw = localStorage.getItem(PREV_STORAGE_KEY);
      if (prevRaw) {
        const prev = JSON.parse(prevRaw);
        return {
          wineWishlist: prev.wineWishlist || {},
          wineTastings: prev.wineTastings || {},
          gsheetWebhook: prev.gsheetWebhook || ''
        };
      }
      return {};
    }
    catch { return {}; }
  }
  const saved = loadSaved();

  const state = {
    days: Array.isArray(saved.days) && saved.days.length === DEFAULT_DAYS.length
      ? saved.days
      : deepClone(DEFAULT_DAYS),
    countryFilter: 'all',
    activeTab: 'itinerary',
    savedSubtab: 'somsik',
    activeDay: 2,
    overviewMode: false,
    scrollMapSync: true,
    chromeCollapsed: false,
    scrollActiveStopId: null,
    scrollOverviewDay: null,
    explorerRegion: 'melbourne',
    explorerCat: 'all',
    showWineGuide: true,
    mobileMode: 'split',
    mapCountry: 'au',
    mapStyleIdx: 0,
    layers: {
      route: true,
      wineries: true,
      stays: true,
      saved: true
    },
    winerySearch: '',
    wineryRegion: 'all',
    wineryFilter: null,
    savedSearch: '',
    savedCat: 'all',
    selected: null,
    checklist: saved.checklist || Object.fromEntries(DEFAULT_CHECKLIST.map(c => [c.id, c.done])),
    dayStatus: saved.dayStatus || Object.fromEntries(DEFAULT_DAYS.map(d => [d.day, d.status])),
    wineWishlist: saved.wineWishlist || {},
    wineTastings: saved.wineTastings || {},
    openCatalogIds: {},
    tastingEdit: null, // { wineryId, bottleId }
    sheetApiConnected: false,
    sheetLastSync: '',
    hasUnsavedExcel: false,
    // Place modal & map-pick state
    modalEdit: null, // null for add, { dayNum, stopId } for edit
    modalMeta: {},   // { wineryId, starred, booked }
    pickingOnMap: false,
    // Drag-and-drop state
    dragSource: null // { dayNum, index }
  };

  let localFileHandle = null; // File System Access API handle for live .xlsx writes
  let toastTimer = null;

  function persistState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        days: state.days,
        checklist: state.checklist,
        dayStatus: state.dayStatus,
        wineWishlist: state.wineWishlist,
        wineTastings: state.wineTastings
      }));
    } catch {}
  }

  function showToast(msg, duration = 2600) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), duration);
  }

  function getDay(dayNum) {
    return state.days.find(d => d.day === Number(dayNum)) || state.days[0];
  }

  // ---------------------------------------------------------------------------
  // GOOGLE MAPS STYLE & SVG PIN FACTORY
  // ---------------------------------------------------------------------------
  const EDITORIAL_MAP_STYLE = [
    { featureType: 'landscape', elementType: 'geometry', stylers: [{ color: '#f4f1ea' }] },
    { featureType: 'landscape.natural', elementType: 'geometry', stylers: [{ color: '#ede9df' }] },
    { featureType: 'poi.park', elementType: 'geometry', stylers: [{ color: '#d7e7d0' }] },
    { featureType: 'poi.business', stylers: [{ visibility: 'off' }] },
    { featureType: 'poi.government', stylers: [{ visibility: 'off' }] },
    { featureType: 'poi.school', stylers: [{ visibility: 'off' }] },
    { featureType: 'poi.medical', stylers: [{ visibility: 'off' }] },
    { featureType: 'water', elementType: 'geometry', stylers: [{ color: '#beddf2' }] },
    { featureType: 'water', elementType: 'labels.text.fill', stylers: [{ color: '#477291' }] },
    { featureType: 'road.highway', elementType: 'geometry.fill', stylers: [{ color: '#f7e5be' }] },
    { featureType: 'road.highway', elementType: 'geometry.stroke', stylers: [{ color: '#dfca9b' }] },
    { featureType: 'road.arterial', elementType: 'geometry', stylers: [{ color: '#ffffff' }] },
    { featureType: 'road.local', elementType: 'geometry', stylers: [{ color: '#faf8f4' }] },
    { featureType: 'administrative.locality', elementType: 'labels.text.fill', stylers: [{ color: '#3b3530' }] },
    { featureType: 'transit.line', elementType: 'geometry', stylers: [{ color: '#dcd6ca' }] }
  ];

  const MAP_MODES = [
    { id: 'editorial', label: '🗺️', title: '에디토리얼 지도 (클릭하여 위성 전환)', typeId: 'roadmap', styles: EDITORIAL_MAP_STYLE },
    { id: 'hybrid', label: '🛰️', title: '위성 지도 (클릭하여 지형 전환)', typeId: 'hybrid', styles: null },
    { id: 'terrain', label: '⛰️', title: '지형 지도 (클릭하여 기본 구글맵 전환)', typeId: 'terrain', styles: null },
    { id: 'roadmap', label: '🌐', title: '기본 구글맵 (클릭하여 에디토리얼 전환)', typeId: 'roadmap', styles: [] }
  ];

  function svgDataUrl(svg) {
    return 'data:image/svg+xml;charset=UTF-8,' + encodeURIComponent(svg);
  }

  function makeNumberPinIcon(num, color, selected = false) {
    const size = selected ? 44 : 34;
    const halo = selected
      ? `<circle cx="18" cy="17" r="16.5" fill="${color}" fill-opacity="0.24"/>`
      : '';
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size + 8}" viewBox="0 0 36 44">
      <defs><filter id="s" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="2" stdDeviation="2" flood-opacity="0.28"/></filter></defs>
      ${halo}
      <path filter="url(#s)" d="M18 2C9.7 2 3 8.7 3 17c0 10.6 15 24 15 24s15-13.4 15-24C33 8.7 26.3 2 18 2z" fill="${color}" stroke="#ffffff" stroke-width="${selected ? 3 : 2.2}"/>
      <text x="18" y="21.5" text-anchor="middle" fill="#ffffff" font-family="Plus Jakarta Sans, sans-serif" font-size="13.5" font-weight="700">${num}</text>
    </svg>`;
    return {
      url: svgDataUrl(svg),
      scaledSize: new google.maps.Size(size, size + 8),
      anchor: new google.maps.Point(size / 2, size + 6)
    };
  }

  function makeWineryPinIcon(starred, scheduled, selected = false) {
    const s = selected ? 34 : (starred || scheduled ? 26 : 22);
    const fill = selected ? '#6d0f2c' : (scheduled ? '#881337' : '#be123c');
    const starMark = starred
      ? `<circle cx="24" cy="7" r="5" fill="#f59e0b" stroke="#ffffff" stroke-width="1.5"/>`
      : '';
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${s}" height="${s}" viewBox="0 0 30 30">
      <circle cx="15" cy="15" r="11.5" fill="${fill}" stroke="#ffffff" stroke-width="${selected ? 3 : 2.2}"/>
      <path d="M11.5 9.5h7l-.5 4.2c-.2 1.8-1.5 3.1-3 3.1s-2.8-1.3-3-3.1l-.5-4.2zm3.5 7.3v4.2m-2.5 0h5" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round" fill="none"/>
      ${starMark}
    </svg>`;
    return {
      url: svgDataUrl(svg),
      scaledSize: new google.maps.Size(s, s),
      anchor: new google.maps.Point(s / 2, s / 2)
    };
  }

  function getDayStatusMeta(status) {
    if (status === '예약 완료') {
      return { dot: 'done', badge: 'badge-done', label: '✓ 예약 완료' };
    }
    if (status === '가예약(무료취소)' || (status && status.includes('가예약'))) {
      return { dot: 'pending', badge: 'badge-pending', label: `⏳ ${status}` };
    }
    return { dot: 'todo', badge: 'badge-todo', label: `● ${status || '예약 필요'}` };
  }

  function getStayStatusMeta(st) {
    if (st.confirmed) return { badge: 'badge-done', label: '✓ 확정 숙소', short: '확정' };
    if (st.pending) return { badge: 'badge-pending', label: '⏳ 승인대기·가예약', short: '가예약' };
    return { badge: 'badge-todo', label: '🏡 숙소 후보', short: '후보' };
  }

  function makeStayPinIcon(confirmed, selected = false, pending = false) {
    const s = selected ? 36 : 29;
    const fill = confirmed ? '#15803d' : (pending ? '#2563eb' : '#d97706');
    const dash = confirmed ? '' : 'stroke-dasharray="3,2"';
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${s}" height="${s}" viewBox="0 0 32 32">
      <rect x="3" y="3" width="26" height="26" rx="8" fill="${fill}" stroke="#ffffff" stroke-width="${selected ? 3 : 2.2}" ${dash}/>
      <path d="M9.5 16.2L16 10.5l6.5 5.7M11.5 15v6.5h9V15" stroke="#ffffff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
    </svg>`;
    return {
      url: svgDataUrl(svg),
      scaledSize: new google.maps.Size(s, s),
      anchor: new google.maps.Point(s / 2, s / 2)
    };
  }

  function makeSavedPinIcon(selected = false) {
    const s = selected ? 34 : 25;
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${s}" height="${s}" viewBox="0 0 30 30">
      <circle cx="15" cy="15" r="11.5" fill="#db2777" stroke="#ffffff" stroke-width="${selected ? 3 : 2.2}"/>
      <path d="M15 20.8s-5.4-3.4-5.4-7.1c0-1.9 1.4-3.3 3.1-3.3 1.1 0 2 .6 2.3 1.4.3-.8 1.2-1.4 2.3-1.4 1.7 0 3.1 1.4 3.1 3.3 0 3.7-5.4 7.1-5.4 7.1z" fill="#ffffff"/>
    </svg>`;
    return {
      url: svgDataUrl(svg),
      scaledSize: new google.maps.Size(s, s),
      anchor: new google.maps.Point(s / 2, s / 2)
    };
  }

  function makeDotIcon(color, size = 14, stroke = '#ffffff') {
    const s = Math.max(20, size + 10);
    const r = Math.round(size / 2);
    const cx = s / 2;
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${s}" height="${s}" viewBox="0 0 ${s} ${s}">
      <circle cx="${cx}" cy="${cx}" r="${r}" fill="${color}" stroke="${stroke}" stroke-width="2.5"/>
    </svg>`;
    return {
      url: svgDataUrl(svg),
      scaledSize: new google.maps.Size(s, s),
      anchor: new google.maps.Point(cx, cx)
    };
  }

  // ---------------------------------------------------------------------------
  // GOOGLE MAPS INSTANCE & OVERLAY MANAGEMENT
  // ---------------------------------------------------------------------------
  let map = null;
  let geocoder = null;
  let routeMarkers = [];
  let routeMarkerMeta = [];
  let routePolylines = [];
  let wineryMarkers = [];
  let stayMarkers = [];
  let savedMarkers = [];
  let regionExplorerMarkers = [];

  // Scroll-driven header auto-hide & map sync runtime guards
  let chromeToggleLockUntil = 0;
  let ignoreItineraryScrollUntil = 0;
  let manualMapHoldUntil = 0;
  let scrollMapTimer = null;
  const lastScrollTopByEl = new WeakMap();

  window.gm_authFailure = function () {
    const banner = document.getElementById('map-error-banner');
    const msg = document.getElementById('map-error-msg');
    if (banner) banner.classList.remove('hidden');
    if (msg) {
      msg.textContent = 'Google Maps API 키 인증에 실패했습니다(도메인 리퍼러 제한 또는 결제 설정 확인 필요). 왼쪽 일정 편집·엑셀 연동 기능은 정상 동작합니다.';
    }
  };

  window.initHojillandMap = function () {
    const mapEl = document.getElementById('google-map');
    if (!mapEl || typeof google === 'undefined' || !google.maps) return;

    geocoder = new google.maps.Geocoder();
    map = new google.maps.Map(mapEl, {
      center: { lat: -37.812, lng: 144.962 },
      zoom: 12,
      styles: EDITORIAL_MAP_STYLE,
      mapTypeControl: false,
      streetViewControl: true,
      fullscreenControl: false,
      zoomControl: true,
      zoomControlOptions: { position: google.maps.ControlPosition.RIGHT_BOTTOM },
      gestureHandling: 'greedy'
    });

    map.addListener('dragstart', () => {
      manualMapHoldUntil = Date.now() + 1800;
    });

    map.addListener('click', (e) => {
      if (state.pickingOnMap && e.latLng) {
        const lat = Number(e.latLng.lat().toFixed(6));
        const lng = Number(e.latLng.lng().toFixed(6));
        finishMapPick(lat, lng);
      } else {
        closeSheet();
      }
    });

    renderAllMapLayers();
    fitActiveDay();
  };

  function clearMarkerList(list) {
    list.forEach(m => m.setMap(null));
    list.length = 0;
  }

  function renderAllMapLayers() {
    if (!map) return;
    renderRouteLayer();
    renderWineryLayer();
    renderStayLayer();
    renderSavedLayer();
    renderRegionExplorerLayer();
  }

  function renderRouteLayer() {
    clearMarkerList(routeMarkers);
    routeMarkerMeta.length = 0;
    clearMarkerList(routePolylines);
    if (!state.layers.route) return;

    const d = getDay(state.activeDay);
    if (!d || !d.stops.length) return;

    const path = d.stops.map(s => ({ lat: s.lat, lng: s.lng }));
    if (path.length >= 2) {
      routePolylines.push(new google.maps.Polyline({
        path,
        geodesic: true,
        strokeColor: '#881337',
        strokeOpacity: 0.22,
        strokeWeight: 9,
        map
      }));
      routePolylines.push(new google.maps.Polyline({
        path,
        geodesic: true,
        strokeColor: '#9f1239',
        strokeOpacity: 0.92,
        strokeWeight: 3.5,
        icons: [{
          icon: {
            path: google.maps.SymbolPath.FORWARD_CLOSED_ARROW,
            scale: 3.2,
            fillColor: '#9f1239',
            fillOpacity: 1,
            strokeColor: '#ffffff',
            strokeWeight: 1
          },
          offset: '50%',
          repeat: '120px'
        }],
        map
      }));
    }

    const kindColor = {
      winery: '#881337',
      activity: '#0f766e',
      stay: '#15803d',
      food: '#c2410c',
      airport: '#2563eb'
    };

    d.stops.forEach((stop, idx) => {
      const color = kindColor[stop.kind] || '#0f766e';
      const isSel = Boolean(
        (state.selected && (
          (state.selected.kind === 'stop' && state.selected.id === stop.id) ||
          (state.selected.kind === 'winery' && stop.wineryId && state.selected.id === stop.wineryId)
        )) ||
        (state.scrollActiveStopId && state.scrollActiveStopId === stop.id)
      );
      const marker = new google.maps.Marker({
        position: { lat: stop.lat, lng: stop.lng },
        map,
        title: `${idx + 1}. ${stop.name}`,
        icon: makeNumberPinIcon(idx + 1, color, isSel),
        zIndex: isSel ? 950 : 500 + (30 - idx)
      });
      marker.addListener('click', () => {
        if (state.pickingOnMap) return;
        selectItem({ kind: 'stop', id: stop.id, data: stop, dayNum: d.day, order: idx + 1 });
      });
      routeMarkers.push(marker);
      routeMarkerMeta.push({ marker, stopId: stop.id, stop, order: idx + 1, color, active: isSel });
    });
  }

  function highlightScrollStopOnMap(stopId) {
    if (!map || !routeMarkerMeta.length) return;
    routeMarkerMeta.forEach((meta, idx) => {
      const isSel = Boolean(
        (state.selected && (
          (state.selected.kind === 'stop' && state.selected.id === meta.stopId) ||
          (state.selected.kind === 'winery' && meta.stop.wineryId && state.selected.id === meta.stop.wineryId)
        )) ||
        (stopId && meta.stopId === stopId)
      );
      if (meta.active !== isSel) {
        meta.active = isSel;
        meta.marker.setIcon(makeNumberPinIcon(meta.order, meta.color, isSel));
        meta.marker.setZIndex(isSel ? 950 : 500 + (30 - idx));
      }
    });
  }

  function setMapScrollPill(text) {
    const pill = document.getElementById('map-scroll-pill');
    if (!pill) return;
    if (!text) {
      pill.classList.add('hidden');
      pill.textContent = '';
    } else {
      pill.textContent = text;
      pill.classList.remove('hidden');
    }
  }

  function setChromeCollapsed(collapsed) {
    const next = Boolean(collapsed);
    if (state.chromeCollapsed === next) return;
    state.chromeCollapsed = next;
    chromeToggleLockUntil = Date.now() + 340;
    const shell = document.getElementById('app-shell');
    if (shell) shell.classList.toggle('chrome-collapsed', next);
    if (map && typeof google !== 'undefined') {
      setTimeout(() => google.maps.event.trigger(map, 'resize'), 240);
    }
  }

  function syncItineraryScrollToMap() {
    if (!state.scrollMapSync || state.activeTab !== 'itinerary') return;
    const body = document.getElementById('itinerary-body');
    if (!body) return;

    const cRect = body.getBoundingClientRect();
    if (!cRect.height) return;
    const nearBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - 24;
    const focusY = cRect.top + Math.min(cRect.height * 0.30, 120);

    // Overview mode (20-day summary cards): smoothly switch previewed day on map
    if (state.overviewMode) {
      const cards = Array.from(body.querySelectorAll('.item-card[data-overview-day]'));
      if (!cards.length) return;
      let chosen = nearBottom ? cards[cards.length - 1] : cards[0];
      if (!nearBottom) {
        let bestDist = Infinity;
        for (const card of cards) {
          const r = card.getBoundingClientRect();
          if (r.bottom < cRect.top || r.top > cRect.bottom) continue;
          const anchorY = r.top + Math.min(r.height * 0.35, 34);
          const dist = Math.abs(anchorY - focusY);
          if (dist < bestDist) {
            bestDist = dist;
            chosen = card;
          }
        }
      }
      const dayNum = Number(chosen.dataset.overviewDay);
      if (!dayNum || dayNum === state.scrollOverviewDay) return;
      state.scrollOverviewDay = dayNum;
      cards.forEach(c => c.classList.toggle('scroll-active', c === chosen));

      const d = getDay(dayNum);
      if (!d) return;
      state.activeDay = dayNum;
      document.querySelectorAll('#day-strip .day-pill').forEach(p => {
        p.classList.toggle('active', p.id === `day-pill-${dayNum}`);
      });
      const pillEl = document.getElementById(`day-pill-${dayNum}`);
      if (pillEl) pillEl.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });

      setMapScrollPill(`📅 Day ${d.day} · ${d.region}`);
      if (scrollMapTimer) clearTimeout(scrollMapTimer);
      scrollMapTimer = setTimeout(() => {
        if (!state.scrollMapSync || !state.overviewMode) return;
        renderRouteLayer();
        if (Date.now() > manualMapHoldUntil) fitActiveDay();
      }, 130);
      return;
    }

    // Day detail mode: sync visible stop card with map pan + enlarged numbered pin
    const cards = Array.from(body.querySelectorAll('.item-card[data-stop-id]'));
    if (!cards.length) return;

    if (body.scrollTop < 44) {
      cards.forEach(c => c.classList.remove('scroll-active'));
      if (state.scrollActiveStopId !== null) {
        state.scrollActiveStopId = null;
        highlightScrollStopOnMap(null);
        setMapScrollPill('');
        if (scrollMapTimer) clearTimeout(scrollMapTimer);
        scrollMapTimer = setTimeout(() => {
          if (state.scrollActiveStopId === null && state.scrollMapSync && Date.now() > manualMapHoldUntil) {
            fitActiveDay();
          }
        }, 120);
      }
      return;
    }

    let chosen = nearBottom ? cards[cards.length - 1] : null;
    if (!chosen) {
      let bestDist = Infinity;
      for (const card of cards) {
        const r = card.getBoundingClientRect();
        if (r.bottom < cRect.top + 4 || r.top > cRect.bottom - 4) continue;
        const anchorY = r.top + Math.min(r.height * 0.35, 36);
        const dist = Math.abs(anchorY - focusY);
        if (dist < bestDist) {
          bestDist = dist;
          chosen = card;
        }
      }
    }
    if (!chosen) return;

    const stopId = chosen.dataset.stopId;
    if (!stopId || stopId === state.scrollActiveStopId) return;

    state.scrollActiveStopId = stopId;
    cards.forEach(c => c.classList.toggle('scroll-active', c === chosen));

    const d = getDay(state.activeDay);
    if (!d) return;
    const idx = d.stops.findIndex(s => s.id === stopId);
    if (idx < 0) return;
    const stop = d.stops[idx];

    highlightScrollStopOnMap(stopId);
    setMapScrollPill(`📍 ${idx + 1}. ${stop.name}`);

    if (scrollMapTimer) clearTimeout(scrollMapTimer);
    scrollMapTimer = setTimeout(() => {
      if (!map || !state.scrollMapSync || state.scrollActiveStopId !== stopId) return;
      if (Date.now() < manualMapHoldUntil) return;
      if (d.mapCountry && state.mapCountry !== d.mapCountry) {
        state.mapCountry = d.mapCountry;
        updateSwitchCountryBtn();
      }
      const curZoom = map.getZoom() || 12;
      if (curZoom < 13) map.setZoom(13);
      map.panTo({ lat: stop.lat, lng: stop.lng });
    }, 120);
  }

  function handleScrollChromeAutoHide(el) {
    const now = Date.now();
    const curTop = Math.max(0, el.scrollTop);
    const prevTop = lastScrollTopByEl.has(el) ? lastScrollTopByEl.get(el) : curTop;
    lastScrollTopByEl.set(el, curTop);

    if (now < chromeToggleLockUntil) return;
    if (el.id === 'itinerary-body' && now < ignoreItineraryScrollUntil) return;

    const delta = curTop - prevTop;
    const maxScroll = el.scrollHeight - el.clientHeight;
    if (curTop <= 14) {
      setChromeCollapsed(false);
    } else if (delta > 8 && curTop > 34 && maxScroll > 70) {
      setChromeCollapsed(true);
    } else if (delta < -14) {
      setChromeCollapsed(false);
    }
  }

  function bindScrollExperience() {
    const scrollIds = ['itinerary-body', 'region-explorer-body', 'winery-list', 'saved-list', 'bookings-content'];
    scrollIds.forEach(id => {
      const el = document.getElementById(id);
      if (!el) return;
      lastScrollTopByEl.set(el, 0);
      let rafPending = false;
      el.addEventListener('scroll', () => {
        if (rafPending) return;
        rafPending = true;
        requestAnimationFrame(() => {
          rafPending = false;
          handleScrollChromeAutoHide(el);
          if (id === 'itinerary-body' && Date.now() >= ignoreItineraryScrollUntil) {
            syncItineraryScrollToMap();
          }
        });
      }, { passive: true });
    });

    const btnScrollSync = document.getElementById('btn-scroll-sync');
    if (btnScrollSync) {
      btnScrollSync.addEventListener('click', () => {
        state.scrollMapSync = !state.scrollMapSync;
        updateUIState();
        if (!state.scrollMapSync) {
          state.scrollActiveStopId = null;
          state.scrollOverviewDay = null;
          highlightScrollStopOnMap(null);
          setMapScrollPill('');
          document.querySelectorAll('#itinerary-body .scroll-active').forEach(c => c.classList.remove('scroll-active'));
          showToast('🧭 일정 스크롤 지도 연동을 일시 정지했습니다.');
        } else {
          syncItineraryScrollToMap();
          showToast('🧭 일정 스크롤에 맞춰 지도가 자동으로 움직입니다!');
        }
      });
    }

    const btnShowTopbar = document.getElementById('btn-show-topbar');
    if (btnShowTopbar) {
      btnShowTopbar.addEventListener('click', () => {
        setChromeCollapsed(false);
      });
    }
  }

  function renderWineryLayer() {
    clearMarkerList(wineryMarkers);
    const wineryMode = state.activeTab === 'wineries';
    if (!state.layers.wineries && !wineryMode) return;

    const activeDayObj = getDay(state.activeDay);
    const activeDayWineryIds = new Set(
      (state.layers.route && activeDayObj && !wineryMode)
        ? activeDayObj.stops.filter(s => s.wineryId).map(s => s.wineryId)
        : []
    );

    const list = wineryMode ? getFilteredWineries() : WINERIES.filter(w =>
      state.countryFilter === 'all' || w.country === state.countryFilter
    );

    list.forEach(w => {
      if (activeDayWineryIds.has(w.id)) return;
      const isSel = state.selected && state.selected.kind === 'winery' && state.selected.id === w.id;
      const marker = new google.maps.Marker({
        position: { lat: w.lat, lng: w.lng },
        map,
        title: `🍷 ${w.name} (${w.price})`,
        icon: makeWineryPinIcon(w.starred, w.days && w.days.length > 0, isSel),
        zIndex: isSel ? 850 : (w.starred ? 240 : 200)
      });
      marker.addListener('click', () => {
        if (state.pickingOnMap) return;
        selectItem({ kind: 'winery', id: w.id, data: w });
      });
      wineryMarkers.push(marker);
    });
  }

  function renderStayLayer() {
    clearMarkerList(stayMarkers);
    const staysMode = state.activeTab === 'saved' && state.savedSubtab === 'stays';
    if (!state.layers.stays && !staysMode) return;

    const list = STAYS.filter(s => state.countryFilter === 'all' || s.country === state.countryFilter);
    list.forEach(st => {
      const isSel = state.selected && state.selected.kind === 'stay' && state.selected.id === st.id;
      const sm = getStayStatusMeta(st);
      const marker = new google.maps.Marker({
        position: { lat: st.lat, lng: st.lng },
        map,
        title: `🏡 ${st.name} (${sm.short})`,
        icon: makeStayPinIcon(st.confirmed, isSel, Boolean(st.pending)),
        zIndex: isSel ? 860 : (st.confirmed ? 310 : (st.pending ? 295 : 280))
      });
      marker.addListener('click', () => {
        if (state.pickingOnMap) return;
        selectItem({ kind: 'stay', id: st.id, data: st });
      });
      stayMarkers.push(marker);
    });
  }

  function renderSavedLayer() {
    clearMarkerList(savedMarkers);
    const savedMode = state.activeTab === 'saved' && state.savedSubtab === 'somsik';
    if (!state.layers.saved && !savedMode) return;

    const list = savedMode ? getFilteredSavedPlaces() : SAVED_PLACES.filter(p =>
      state.countryFilter === 'all' || p.country === state.countryFilter
    );

    list.forEach(p => {
      const isSel = state.selected && state.selected.kind === 'saved' && state.selected.id === p.id;
      const marker = new google.maps.Marker({
        position: { lat: p.lat, lng: p.lng },
        map,
        title: `🩷 ${p.name}${p.personalNote ? ' — ' + p.personalNote : ''}`,
        icon: makeSavedPinIcon(isSel),
        zIndex: isSel ? 840 : 180
      });
      marker.addListener('click', () => {
        if (state.pickingOnMap) return;
        selectItem({ kind: 'saved', id: p.id, data: p });
      });
      savedMarkers.push(marker);
    });
  }

  // ---------------------------------------------------------------------------
  // CAMERA & DISTANCE HELPERS
  // ---------------------------------------------------------------------------
  function fitPoints(pts, maxZoom = 14) {
    if (!map || !pts || !pts.length) return;
    if (pts.length === 1) {
      map.panTo({ lat: pts[0].lat, lng: pts[0].lng });
      map.setZoom(Math.min(maxZoom, 13));
      return;
    }
    const bounds = new google.maps.LatLngBounds();
    pts.forEach(p => bounds.extend({ lat: p.lat, lng: p.lng }));
    map.fitBounds(bounds, { top: 105, right: 60, bottom: 70, left: 45 });
    google.maps.event.addListenerOnce(map, 'idle', () => {
      if (map.getZoom() > maxZoom) map.setZoom(maxZoom);
    });
  }

  function fitActiveDay() {
    const d = getDay(state.activeDay);
    if (!d) return;
    state.mapCountry = d.mapCountry;
    updateSwitchCountryBtn();
    fitPoints(d.stops, d.day === 2 || d.day === 3 ? 14 : 13);
  }

  function panToPoint(lat, lng, zoom = 14, country = null) {
    if (!map) return;
    if (country) {
      state.mapCountry = country;
      updateSwitchCountryBtn();
    }
    map.panTo({ lat, lng });
    if (map.getZoom() < zoom) map.setZoom(zoom);
  }

  function haversineKm(lat1, lng1, lat2, lng2) {
    const R = 6371;
    const dLat = (lat2 - lat1) * Math.PI / 180;
    const dLng = (lng2 - lng1) * Math.PI / 180;
    const a = Math.sin(dLat / 2) ** 2 +
      Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) * Math.sin(dLng / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  function computeDayDistanceKm(stops) {
    if (!stops || stops.length < 2) return 0;
    let total = 0;
    for (let i = 0; i < stops.length - 1; i++) {
      total += haversineKm(stops[i].lat, stops[i].lng, stops[i + 1].lat, stops[i + 1].lng);
    }
    return Math.round(total * 1.22);
  }

  function gmapsPlaceUrl(name, lat, lng) {
    const m = name.match(/\(([^)]+)\)/);
    const clean = (m && /[A-Za-z]{3,}/.test(m[1]))
      ? `${m[1]} ${lat < -41 ? 'New Zealand' : 'Australia'}`
      : `${name.replace(/★.*$/, '').trim()} ${lat < -41 ? 'New Zealand' : 'Australia'}`;
    return `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(clean)}`;
  }

  function gmapsRouteUrl(stops) {
    if (!stops || !stops.length) return '#';
    if (stops.length === 1) return gmapsPlaceUrl(stops[0].name, stops[0].lat, stops[0].lng);
    const origin = `${stops[0].lat},${stops[0].lng}`;
    const dest = `${stops[stops.length - 1].lat},${stops[stops.length - 1].lng}`;
    const mid = stops.slice(1, -1).map(s => `${s.lat},${s.lng}`).join('|');
    return `https://www.google.com/maps/dir/?api=1&origin=${origin}&destination=${dest}${mid ? '&waypoints=' + encodeURIComponent(mid) : ''}`;
  }

  // ---------------------------------------------------------------------------
  // EXCEL (.XLSX) & GOOGLE SHEETS SYNC ENGINE
  // ---------------------------------------------------------------------------
  function formatDayForSheetRow(d) {
    const nonWineries = d.stops.filter(s => s.kind !== 'winery');
    const wineries = d.stops.filter(s => s.kind === 'winery');
    const coreText = nonWineries.length
      ? nonWineries.map(s => `${s.time ? s.time + ' ' : ''}${s.name}`).join(' → ')
      : d.summary;
    const wineryText = wineries.length
      ? wineries.map(s => `${s.time ? s.time + ' ' : ''}${s.name}`).join('\n')
      : '-';
    return {
      '일차': `Day ${d.day}`,
      '날짜/요일': d.date,
      '권역 및 이동 동선': d.region,
      '핵심 일정': coreText,
      '와이너리 일정': wineryText,
      '이동·주차 전략': d.transport,
      '당일 숙소': d.stay,
      '예약 상태': state.dayStatus[d.day] || d.status,
      '방문·마감 시간': d.timing,
      '동선·거리 메모': d.memo,
      '경유지_JSON': JSON.stringify(d.stops)
    };
  }

  function formatWineryRow(w) {
    return {
      '와이너리명': w.name,
      '세부 지역': w.region,
      '방문 추천 형태': w.type,
      '대표 품종': w.grapes,
      '기본 시음 가격': w.price,
      '시음비 면제 조건': w.waiver,
      '레스토랑/다이닝': w.dining,
      '인근 숙박 옵션': w.stay,
      '예약 필요 여부 & 영업시간': w.booking,
      '주요 특징': w.note
    };
  }

  function buildExcelWorkbook() {
    if (typeof XLSX === 'undefined') {
      throw new Error('SheetJS(XLSX) 라이브러리를 불러오지 못했습니다.');
    }
    const wb = XLSX.utils.book_new();

    const auDays = state.days.filter(d => d.country === 'au' || d.country === 'both').map(formatDayForSheetRow);
    const nzDays = state.days.filter(d => d.country === 'nz' || d.country === 'both').map(formatDayForSheetRow);
    const auWineries = WINERIES.filter(w => w.country === 'au').map(formatWineryRow);
    const nzWineries = WINERIES.filter(w => w.country === 'nz').map(formatWineryRow);

    const dayCols = [
      { wch: 9 }, { wch: 13 }, { wch: 28 }, { wch: 46 }, { wch: 36 },
      { wch: 28 }, { wch: 28 }, { wch: 11 }, { wch: 30 }, { wch: 42 }, { wch: 24 }
    ];
    const wineryCols = [
      { wch: 32 }, { wch: 16 }, { wch: 15 }, { wch: 24 }, { wch: 12 },
      { wch: 28 }, { wch: 28 }, { wch: 24 }, { wch: 28 }, { wch: 48 }
    ];

    const wsNzDays = XLSX.utils.json_to_sheet(nzDays);
    wsNzDays['!cols'] = dayCols;
    XLSX.utils.book_append_sheet(wb, wsNzDays, '퀸스타운 여행 일정');

    const wsNzWin = XLSX.utils.json_to_sheet(nzWineries);
    wsNzWin['!cols'] = wineryCols;
    XLSX.utils.book_append_sheet(wb, wsNzWin, '퀸스타운 와이너리');

    const wsAuDays = XLSX.utils.json_to_sheet(auDays);
    wsAuDays['!cols'] = dayCols;
    XLSX.utils.book_append_sheet(wb, wsAuDays, '호주 여행 일정');

    const wsAuWin = XLSX.utils.json_to_sheet(auWineries);
    wsAuWin['!cols'] = wineryCols;
    XLSX.utils.book_append_sheet(wb, wsAuWin, '호주 와이너리');

    return wb;
  }

  async function writeWorkbookToLocalHandle() {
    if (!localFileHandle) return false;
    const wb = buildExcelWorkbook();
    const out = XLSX.write(wb, { bookType: 'xlsx', type: 'array' });
    const writable = await localFileHandle.createWritable();
    await writable.write(new Blob([out], {
      type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    }));
    await writable.close();
    return true;
  }

  function buildAppsScriptPayload() {
    function makeRows(country) {
      return state.days
        .filter(d => d.country === country || d.country === 'both')
        .map(d => {
          const nonWineries = d.stops.filter(s => s.kind !== 'winery');
          const wineries = d.stops.filter(s => s.kind === 'winery');
          const coreText = nonWineries.length
            ? nonWineries.map(s => (s.time ? s.time + ' ' : '') + s.name).join(' → ')
            : d.summary;
          const wineryText = wineries.length
            ? wineries.map(s => (s.time ? s.time + ' ' : '') + s.name).join('\n')
            : '-';
          return {
            day: d.day,
            coreText,
            wineryText,
            stay: d.stay,
            status: state.dayStatus[d.day] || d.status,
            memo: d.memo
          };
        });
    }
    return {
      days: state.days,
      dayStatus: state.dayStatus,
      checklist: state.checklist,
      wineWishlist: state.wineWishlist,
      wineTastings: state.wineTastings,
      auRows: makeRows('au'),
      nzRows: makeRows('nz')
    };
  }

  async function syncFromGoogleSheet(silent = false) {
    if (!APPS_SCRIPT_URL || !API_TOKEN) return false;
    try {
      const url = APPS_SCRIPT_URL + '?action=load&token=' + encodeURIComponent(API_TOKEN) + '&t=' + Date.now();
      const res = await fetch(url, { method: 'GET', credentials: 'omit', redirect: 'follow' });
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch { data = null; }

      if (!data || !data.ok) {
        state.sheetApiConnected = false;
        updateSyncIndicators();
        if (!silent) {
          showToast('구글 시트 API가 아직 업데이트되지 않았습니다. 최신 Code.gs를 Apps Script에 배포해 주세요.', 3800);
        }
        return false;
      }

      if (data.savedState) {
        if (Array.isArray(data.savedState.days) && data.savedState.days.length === DEFAULT_DAYS.length) {
          state.days = data.savedState.days;
        }
        if (data.savedState.dayStatus) state.dayStatus = data.savedState.dayStatus;
        if (data.savedState.checklist) state.checklist = data.savedState.checklist;
        if (data.savedState.wineWishlist && typeof data.savedState.wineWishlist === 'object') {
          state.wineWishlist = { ...data.savedState.wineWishlist, ...state.wineWishlist };
        }
        if (data.savedState.wineTastings && typeof data.savedState.wineTastings === 'object') {
          state.wineTastings = { ...data.savedState.wineTastings, ...state.wineTastings };
        }
      }

      if (data.sheetOverrides) {
        state.days.forEach(d => {
          const ov = data.sheetOverrides[d.day] || data.sheetOverrides[String(d.day)];
          if (!ov) return;
          if (ov.stay) d.stay = ov.stay;
          if (ov.status) state.dayStatus[d.day] = ov.status;
          if (ov.memo) d.memo = ov.memo;
        });
      }

      state.sheetApiConnected = true;
      state.sheetLastSync = new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' });
      state.hasUnsavedExcel = false;
      persistState();
      renderDayStrip();
      renderItineraryBody();
      renderRegionExplorerPills();
      renderRegionExplorerBody();
      renderWineryList();
      renderBookingsTab();
      renderAllMapLayers();
      updateSyncIndicators();
      if (!silent) showToast('✅ Google Sheets 최신 일정을 불러왔습니다!');
      return true;
    } catch (err) {
      state.sheetApiConnected = false;
      updateSyncIndicators();
      if (!silent) showToast('구글 시트 연결 중 네트워크 오류가 발생했습니다.');
      return false;
    }
  }

  async function pushToGoogleSheet() {
    if (!APPS_SCRIPT_URL || !API_TOKEN) return false;
    const res = await fetch(APPS_SCRIPT_URL, {
      method: 'POST',
      credentials: 'omit',
      redirect: 'follow',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify({
        action: 'save',
        token: API_TOKEN,
        payload: buildAppsScriptPayload()
      })
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = null; }
    if (!data || !data.ok) {
      state.sheetApiConnected = false;
      updateSyncIndicators();
      return false;
    }
    state.sheetApiConnected = true;
    state.sheetLastSync = new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' });
    return true;
  }

  function syncCellarToCloud() {
    if (!APPS_SCRIPT_URL || !API_TOKEN) return;
    pushToGoogleSheet().then(ok => {
      if (ok) updateSyncIndicators();
    }).catch(() => {});
  }

  async function onScheduleMutated(actionLabel) {
    persistState();
    renderDayStrip();
    renderItineraryBody();
    renderAllMapLayers();

    const syncedTargets = [];
    if (localFileHandle) {
      try {
        await writeWorkbookToLocalHandle();
        syncedTargets.push('로컬 엑셀(.xlsx)');
      } catch (err) {
        console.error('Local xlsx write failed:', err);
        localFileHandle = null;
        showToast('로컬 엑셀 권한이 만료되었습니다. 시트·엑셀 메뉴에서 다시 연결해 주세요.', 3400);
      }
    }
    if (APPS_SCRIPT_URL && API_TOKEN) {
      try {
        const ok = await pushToGoogleSheet();
        if (ok) syncedTargets.push('구글 시트');
      } catch (err) {
        console.error('Sheet API sync failed:', err);
      }
    }

    if (syncedTargets.length) {
      state.hasUnsavedExcel = false;
      showToast(`✅ ${actionLabel} · ${syncedTargets.join(' + ')} 자동 반영 완료!`);
    } else {
      state.hasUnsavedExcel = true;
      showToast(`${actionLabel} · 기기에 저장됨 (시트 반영은 Code.gs 업데이트 후 자동 적용)`, 3200);
    }
    updateSyncIndicators();
  }

  function updateSyncIndicators() {
    const dot = document.getElementById('excel-sync-dot');
    const localBadge = document.getElementById('local-xlsx-badge');
    const gsheetBadge = document.getElementById('gsheet-badge');
    const gsheetHint = document.getElementById('gsheet-hint');

    const anyConnected = Boolean(localFileHandle || state.sheetApiConnected);
    if (dot) {
      dot.classList.remove('connected', 'dirty');
      if (anyConnected) dot.classList.add('connected');
      else if (state.hasUnsavedExcel) dot.classList.add('dirty');
    }
    if (localBadge) {
      localBadge.textContent = localFileHandle ? `연결됨 (${localFileHandle.name})` : '미연결';
      localBadge.className = `badge ${localFileHandle ? 'badge-done' : 'badge-neutral'}`;
    }
    if (gsheetBadge) {
      gsheetBadge.textContent = state.sheetApiConnected
        ? `실시간 연결됨${state.sheetLastSync ? ' · ' + state.sheetLastSync : ''}`
        : 'API 업데이트 대기';
      gsheetBadge.className = `badge ${state.sheetApiConnected ? 'badge-done' : 'badge-warn'}`;
    }
    if (gsheetHint) {
      gsheetHint.innerHTML = state.sheetApiConnected
        ? 'Google Sheets와 실시간 양방향 연결 중입니다. 장소를 추가하거나 순서를 바꾸면 자동으로 시트에 반영됩니다.'
        : '아래 <strong>최신 Code.gs 복사</strong>를 눌러 Apps Script에 붙여넣고 <code>배포 → 배포 관리 → 새 버전</code>을 1회만 적용하면 양방향 실시간 동기화가 바로 켜집니다.';
    }
  }

  // ---------------------------------------------------------------------------
  // FLOATING PLACE DETAIL SHEET
  // ---------------------------------------------------------------------------
  function selectItem(item) {
    state.selected = item;
    renderSheet(item);
    renderAllMapLayers();
    if (state.activeTab === 'itinerary') renderItineraryBody();
    if (state.activeTab === 'regions') renderRegionExplorerBody();
    if (state.activeTab === 'wineries') renderWineryList();
    if (state.activeTab === 'saved') renderSavedList();
  }

  function closeSheet() {
    state.selected = null;
    document.getElementById('place-sheet').classList.add('hidden');
    renderAllMapLayers();
  }

  function renderSheet(item) {
    const sheet = document.getElementById('place-sheet');
    const badges = document.getElementById('sheet-badges');
    const title = document.getElementById('sheet-title');
    const sub = document.getElementById('sheet-sub');
    const body = document.getElementById('sheet-body');
    const actions = document.getElementById('sheet-actions');

    let w = null;
    if (item.kind === 'winery') w = item.data;
    else if (item.kind === 'stop' && item.data.wineryId) w = WINERY_BY_ID[item.data.wineryId];

    if (w) {
      const b = [
        `<span class="badge badge-wine">🍷 ${w.region}</span>`,
        `<span class="badge badge-neutral">${w.price}</span>`
      ];
      if (w.rating) b.push(`<span class="badge badge-neutral">★ ${w.rating}</span>`);
      if (w.starred) b.push(`<span class="badge badge-saved">🩷 ${SAVED_LABEL}</span>`);
      if (w.booked) b.push(`<span class="badge badge-done">예약완료</span>`);
      if (w.days && w.days.length) b.push(`<span class="badge badge-alpine">Day ${w.days.join(', ')}</span>`);
      else if (w.recommendedDays && w.recommendedDays.length) b.push(`<span class="badge badge-alpine">✨ Day ${w.recommendedDays.join('·')} 동선 추천</span>`);
      badges.innerHTML = b.join('');
      title.textContent = w.name;
      sub.textContent = `${w.type} · ${w.grapes}`;
      const wGuide = getWineGuideForRegionName(w.region);
      const matchedVarietals = getMatchedVarietalProfiles(w.grapes);
      const officialLink = wGuide && wGuide.officialLinks && wGuide.officialLinks[0];
      const wCat = WINERY_WINE_LISTS[w.id];
      const targetAddDay = (w.recommendedDays && w.recommendedDays[0]) || state.activeDay;
      body.innerHTML = `
        ${w.warning ? `<div class="warn-text" style="margin:0;">⚠️ ${w.warning}</div>` : ''}
        <div>${w.note}</div>
        <div style="color:var(--ink-secondary); display:flex; flex-direction:column; gap:4px; padding-top:4px; border-top:1px solid var(--border);">
          <div><strong>면제:</strong> ${w.waiver}</div>
          <div><strong>다이닝:</strong> ${w.dining}</div>
          <div><strong>예약/영업:</strong> ${w.booking}</div>
        </div>
        ${wCat ? renderWineryCatalogBlock(w, true, true) : ''}
        ${matchedVarietals.length || wGuide ? `
          <div class="sheet-wine-box">
            <strong>🍇 공식 테이스팅 & 테루아 노트${wGuide ? ' · ' + wGuide.sourceLabel : ''}</strong>
            ${wGuide ? `<div style="margin-top:4px;">${wGuide.tagline}</div>` : ''}
            ${matchedVarietals.map(v => `
              <div style="margin-top:5px; padding-top:5px; border-top:1px dashed var(--wine-border);">
                <div><strong>${v.label}</strong> · ${v.aroma}</div>
                <div>${v.palate}</div>
                <div style="color:var(--ink-muted); font-size:11.5px;">🍽️ ${v.pairing}</div>
              </div>
            `).join('')}
          </div>
        ` : ''}
      `;
      actions.innerHTML = `
        <div style="display:flex; gap:5px; flex-wrap:wrap;">
          <button class="btn-alpine" onclick="window.appActions.openAddFromWinery('${w.id}')">+ Day ${targetAddDay}에 추가</button>
          ${w.bookingUrl ? `<a href="${w.bookingUrl}" target="_blank" rel="noopener noreferrer" class="btn-outline">🔗 예약 ↗</a>` : ''}
          ${wCat && wCat.website ? `<a href="${wCat.website}" target="_blank" rel="noopener noreferrer" class="btn-outline">공식 홈페이지 ↗</a>` : (officialLink ? `<a href="${officialLink.url}" target="_blank" rel="noopener noreferrer" class="btn-outline">공식 산지 ↗</a>` : '')}
        </div>
        <a href="${gmapsPlaceUrl(w.name, w.lat, w.lng)}" target="_blank" rel="noopener noreferrer" class="btn-primary">Google Maps ↗</a>
      `;
    } else if (item.kind === 'stay') {
      const st = item.data;
      const sm = getStayStatusMeta(st);
      badges.innerHTML = `
        <span class="badge ${sm.badge}">${sm.label}</span>
        <span class="badge badge-neutral">${st.region}</span>
        <span class="badge badge-alpine">${st.days}</span>
      `;
      title.textContent = st.name;
      sub.textContent = `${st.address}${st.rating ? ' · ★ ' + st.rating : ''}`;
      body.innerHTML = `<div>${st.note}</div>`;
      actions.innerHTML = `
        <div style="display:flex; gap:5px; flex-wrap:wrap;">
          <button class="btn-alpine" onclick="window.appActions.openAddFromStay('${st.id}')">+ Day ${state.activeDay}에 추가</button>
          ${st.url ? `<a href="${st.url}" target="_blank" rel="noopener noreferrer" class="btn-outline">예약 ↗</a>` : ''}
        </div>
        <a href="${gmapsPlaceUrl(st.name, st.lat, st.lng)}" target="_blank" rel="noopener noreferrer" class="btn-primary">Google Maps ↗</a>
      `;
    } else if (item.kind === 'saved') {
      const p = item.data;
      badges.innerHTML = `
        <span class="badge badge-saved">🩷 ${SAVED_LABEL} 저장</span>
        <span class="badge badge-neutral">${p.region} · ${p.type}</span>
        ${p.rating ? `<span class="badge badge-neutral">★ ${p.rating}</span>` : ''}
        ${p.day ? `<span class="badge badge-alpine">Day ${p.day}</span>` : ''}
      `;
      title.textContent = p.name;
      sub.textContent = p.address || p.region;
      body.innerHTML = p.personalNote
        ? `<div class="personal-note" style="margin:0;">💬 ${p.personalNote}</div>`
        : `<div style="color:var(--ink-secondary);">${SAVED_LIST_NAME} 구글맵 목록에 저장된 장소입니다.</div>`;
      actions.innerHTML = `
        <button class="btn-alpine" onclick="window.appActions.openAddFromSaved('${p.id}')">+ Day ${state.activeDay}에 추가</button>
        <a href="${gmapsPlaceUrl(p.name, p.lat, p.lng)}" target="_blank" rel="noopener noreferrer" class="btn-primary">Google Maps ↗</a>
      `;
    } else if (item.kind === 'stop') {
      const s = item.data;
      const kindMap = { activity: '🥾 관광·트래킹', stay: '🏡 숙소', food: '🍽️ 맛집·카페', airport: '✈️ 공항' };
      badges.innerHTML = `
        <span class="badge badge-wine">Day ${item.dayNum} · ${s.time}</span>
        <span class="badge badge-neutral">${kindMap[s.kind] || '경유지'}</span>
        ${s.booked ? `<span class="badge badge-done">확정</span>` : ''}
        ${s.starred ? `<span class="badge badge-saved">🩷 ${SAVED_LABEL}</span>` : ''}
      `;
      title.textContent = s.name;
      sub.textContent = `${item.order}번째 경유지`;
      body.innerHTML = `<div>${s.detail || ''}</div>`;
      actions.innerHTML = `
        <button class="btn-outline" onclick="window.appActions.openEditStopModal(${item.dayNum}, '${s.id}')">✎ 수정</button>
        <a href="${gmapsPlaceUrl(s.name, s.lat, s.lng)}" target="_blank" rel="noopener noreferrer" class="btn-primary">Google Maps ↗</a>
      `;
    }

    sheet.classList.remove('hidden');
  }

  // ---------------------------------------------------------------------------
  // PLACE ADD / EDIT MODAL & MAP PICKING
  // ---------------------------------------------------------------------------
  function populateModalDays(selectedDay) {
    const sel = document.getElementById('pm-day');
    sel.innerHTML = state.days.map(d =>
      `<option value="${d.day}" ${d.day === selectedDay ? 'selected' : ''}>Day ${d.day} · ${d.date} (${d.region})</option>`
    ).join('');
  }

  function openPlaceModal(opts = {}) {
    state.modalEdit = opts.edit || null;
    state.modalMeta = {
      wineryId: opts.wineryId || null,
      starred: Boolean(opts.starred),
      booked: Boolean(opts.booked)
    };

    const heading = document.getElementById('pm-heading');
    const submitBtn = document.getElementById('pm-submit');
    heading.textContent = state.modalEdit ? '경유지 수정' : '일정에 장소 추가';
    submitBtn.textContent = state.modalEdit ? '수정 저장' : '일정에 추가하기';

    const targetDay = opts.dayNum || state.activeDay;
    populateModalDays(targetDay);
    document.getElementById('pm-day').disabled = Boolean(state.modalEdit);

    document.getElementById('pm-time').value = opts.time || '14:00';
    document.getElementById('pm-name').value = opts.name || '';
    document.getElementById('pm-kind').value = opts.kind || 'activity';
    document.getElementById('pm-lat').value = opts.lat !== undefined ? opts.lat : '';
    document.getElementById('pm-lng').value = opts.lng !== undefined ? opts.lng : '';
    document.getElementById('pm-detail').value = opts.detail || '';
    document.getElementById('pm-geo-status').textContent = '';

    document.getElementById('place-modal').classList.remove('hidden');
  }

  function closePlaceModal() {
    document.getElementById('place-modal').classList.add('hidden');
  }

  function startMapPick() {
    state.pickingOnMap = true;
    document.getElementById('place-modal').classList.add('hidden');
    document.getElementById('pick-banner').classList.remove('hidden');
    if (map) map.setOptions({ draggableCursor: 'crosshair' });
    if (window.innerWidth <= 860) {
      state.mobileMode = 'map';
      updateUIState();
    }
  }

  function cancelMapPick(reopenModal = true) {
    state.pickingOnMap = false;
    document.getElementById('pick-banner').classList.add('hidden');
    if (map) map.setOptions({ draggableCursor: null });
    if (reopenModal) document.getElementById('place-modal').classList.remove('hidden');
  }

  function finishMapPick(lat, lng) {
    document.getElementById('pm-lat').value = lat;
    document.getElementById('pm-lng').value = lng;
    document.getElementById('pm-geo-status').textContent = `✅ 지도 위치 선택됨 (${lat}, ${lng})`;
    cancelMapPick(true);

    if (geocoder && !document.getElementById('pm-name').value.trim()) {
      geocoder.geocode({ location: { lat, lng } }, (results, status) => {
        if (status === 'OK' && results && results[0]) {
          document.getElementById('pm-name').value = results[0].formatted_address.split(',')[0];
        }
      });
    }
  }

  function geocodePlaceName() {
    const q = document.getElementById('pm-name').value.trim();
    const statusEl = document.getElementById('pm-geo-status');
    if (!q) {
      statusEl.textContent = '먼저 장소명을 입력해 주세요.';
      return;
    }
    if (!geocoder) {
      statusEl.textContent = '지도 로딩 후 다시 시도하거나 "지도에서 클릭 선택"을 이용해 주세요.';
      return;
    }
    const dayNum = Number(document.getElementById('pm-day').value);
    const regionHint = dayNum <= 10 ? 'Victoria Australia' : 'South Island New Zealand';
    statusEl.textContent = '좌표 검색 중...';

    geocoder.geocode({ address: `${q}, ${regionHint}` }, (results, status) => {
      if (status === 'OK' && results && results[0]) {
        const loc = results[0].geometry.location;
        const lat = Number(loc.lat().toFixed(6));
        const lng = Number(loc.lng().toFixed(6));
        document.getElementById('pm-lat').value = lat;
        document.getElementById('pm-lng').value = lng;
        statusEl.textContent = `✅ 찾음: ${results[0].formatted_address}`;
        panToPoint(lat, lng, 14);
      } else {
        statusEl.textContent = '검색 결과가 없습니다. "📍 지도에서 클릭 선택"으로 바로 찍어보세요!';
      }
    });
  }

  // ---------------------------------------------------------------------------
  // RENDERING LEFT PANEL TABS
  // ---------------------------------------------------------------------------
  function getVisibleDays() {
    if (state.countryFilter === 'au') return state.days.filter(d => d.country === 'au' || d.country === 'both');
    if (state.countryFilter === 'nz') return state.days.filter(d => d.country === 'nz' || d.country === 'both');
    return state.days;
  }

  function renderDayStrip() {
    const strip = document.getElementById('day-strip');
    const list = getVisibleDays();
    document.getElementById('tab-count-days').textContent = list.length;

    strip.innerHTML = list.map(d => {
      const active = d.day === state.activeDay;
      const sm = getDayStatusMeta(state.dayStatus[d.day]);
      const flag = d.country === 'both' ? '✈️' : d.country === 'au' ? '🇦🇺' : '🇳🇿';
      return `
        <button id="day-pill-${d.day}" class="day-pill ${active ? 'active' : ''}" onclick="window.appActions.goToDay(${d.day})">
          <span class="day-pill-top">D${d.day} <span class="status-dot ${sm.dot}"></span></span>
          <span class="day-pill-sub">${flag} ${d.date.slice(0, 5)}</span>
        </button>
      `;
    }).join('');

    const el = document.getElementById(`day-pill-${state.activeDay}`);
    if (el) el.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
  }

  function renderItineraryBody() {
    const body = document.getElementById('itinerary-body');
    const toggleBtn = document.getElementById('btn-overview-toggle');
    toggleBtn.textContent = state.overviewMode ? '선택 일차 상세' : '전체 요약 보기';

    if (state.overviewMode) {
      body.innerHTML = getVisibleDays().map(d => {
        const active = d.day === state.activeDay;
        const scrollActive = d.day === state.scrollOverviewDay;
        const sm = getDayStatusMeta(state.dayStatus[d.day]);
        const wc = d.stops.filter(s => s.kind === 'winery').length;
        return `
          <div class="item-card ${active ? 'selected' : ''} ${scrollActive ? 'scroll-active' : ''}" data-overview-day="${d.day}" onclick="window.appActions.openDayFromOverview(${d.day})">
            <div class="stop-top">
              <span style="font-size:12px; font-weight:700;">${d.country === 'nz' ? '🇳🇿' : d.country === 'both' ? '✈️' : '🇦🇺'} Day ${d.day} · ${d.date}</span>
              <span class="badge ${sm.badge}">${sm.label}</span>
            </div>
            <div class="stop-name">${d.title}</div>
            <p class="stop-desc">🏡 ${d.stay}${d.freeCancel ? ` · 🗓️ 무료취소 ${d.freeCancel}` : ''} · 경유지 ${d.stops.length}곳${wc ? ` (🍷 ${wc})` : ''}</p>
          </div>
        `;
      }).join('');
      return;
    }

    const d = getDay(state.activeDay);
    const sm = getDayStatusMeta(state.dayStatus[d.day]);
    const distKm = computeDayDistanceKm(d.stops);
    const vis = getVisibleDays();
    const pos = vis.findIndex(x => x.day === d.day);
    const prevDay = pos > 0 ? vis[pos - 1].day : null;
    const nextDay = pos < vis.length - 1 ? vis[pos + 1].day : null;

    const kindColor = { winery: '#881337', activity: '#0f766e', stay: '#15803d', food: '#c2410c', airport: '#2563eb' };

    body.innerHTML = `
      <div class="day-hero" data-scroll-hero="true">
        <div class="day-hero-head">
          <div style="min-width:0;">
            <div class="day-meta">
              <strong style="color:var(--ink);">${d.country === 'nz' ? '🇳🇿 뉴질랜드' : d.country === 'both' ? '✈️ 호주→뉴질랜드' : '🇦🇺 호주'} · Day ${d.day}</strong>
              <span>${d.date}</span>
              <span>·</span>
              <span>${d.region}</span>
            </div>
            <h2 class="day-title">${d.title}</h2>
          </div>
          <button class="badge clickable-badge ${sm.badge}" onclick="window.appActions.toggleDayStatus(${d.day})" title="클릭하여 상태 전환 (예약 필요 → 가예약 → 예약 완료)">
            ${sm.label}
          </button>
        </div>

        <p class="stop-desc" style="color:var(--ink);">${d.summary}</p>

        <div class="info-rows">
          <div class="info-row"><span class="info-key">🏡 숙소</span><span><strong>${d.stay}</strong></span></div>
          ${d.freeCancel ? `<div class="info-row"><span class="info-key">🗓️ 무료취소</span><span style="color:#1d4ed8; font-weight:700;">${d.freeCancel}</span></div>` : ''}
          <div class="info-row"><span class="info-key">🚗 이동</span><span>${d.transport}${distKm > 0 ? ` · 약 ${distKm}km` : ''}</span></div>
          <div class="info-row"><span class="info-key">⏰ 유의</span><span style="color:var(--warn); font-weight:600;">${d.timing}</span></div>
        </div>

        <div class="memo-box">💡 ${d.memo}</div>

        ${d.links && d.links.length ? `
          <div class="link-row">
            ${d.links.map(l => `<a class="ext-link" href="${l.url}" target="_blank" rel="noopener noreferrer">${l.label}</a>`).join('')}
          </div>
        ` : ''}

        <div class="action-bar">
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button class="btn-alpine" onclick="window.appActions.openAddBlank(${d.day})">+ 장소 추가</button>
            <button class="btn-primary" onclick="window.appActions.fitActiveDay()">◎ 지도에 맞춤</button>
            <a class="btn-outline" href="${gmapsRouteUrl(d.stops)}" target="_blank" rel="noopener noreferrer">🗺️ 경로 ↗</a>
          </div>
          <div style="display:flex; gap:4px;">
            <button class="btn-outline" ${prevDay ? `onclick="window.appActions.goToDay(${prevDay})"` : 'disabled'}>←</button>
            <button class="btn-outline" ${nextDay ? `onclick="window.appActions.goToDay(${nextDay})"` : 'disabled'}>→</button>
          </div>
        </div>
      </div>

      <div class="section-head">
        <span>동선 타임라인 (${d.stops.length}곳 · 드래그 또는 ↑↓ 순서 변경)</span>
        <button class="ghost-btn" onclick="window.appActions.openAddBlank(${d.day})">+ 추가</button>
      </div>

      ${d.stops.length === 0 ? `<div class="card" style="text-align:center; color:var(--ink-muted); font-size:13px;">등록된 경유지가 없습니다. '+ 장소 추가' 버튼이나 지도/와이너리/${SAVED_LABEL} 핀에서 추가해 보세요.</div>` : ''}

      ${d.stops.map((stop, idx) => {
        const w = stop.wineryId ? WINERY_BY_ID[stop.wineryId] : null;
        const isSel = state.selected && (
          (state.selected.kind === 'stop' && state.selected.id === stop.id) ||
          (state.selected.kind === 'winery' && stop.wineryId && state.selected.id === stop.wineryId)
        );
        const isScrollSel = state.scrollActiveStopId && state.scrollActiveStopId === stop.id;
        return `
          <div class="item-card ${isSel ? 'selected' : ''} ${isScrollSel ? 'scroll-active' : ''}"
            data-stop-id="${stop.id}"
            data-day="${d.day}"
            draggable="true"
            ondragstart="window.appActions.onDragStart(event, ${d.day}, ${idx})"
            ondragover="window.appActions.onDragOver(event)"
            ondragleave="window.appActions.onDragLeave(event)"
            ondrop="window.appActions.onDrop(event, ${d.day}, ${idx})"
            ondragend="window.appActions.onDragEnd(event)"
            onclick="window.appActions.focusStop(${d.day}, '${stop.id}')">
            <div class="stop-row">
              <div class="drag-grip" title="드래그하여 순서 변경">⋮⋮</div>
              <div class="stop-num" style="background:${kindColor[stop.kind] || '#0f766e'};">${idx + 1}</div>
              <div class="stop-content">
                <div class="stop-top">
                  <div style="display:flex; gap:5px; align-items:center; flex-wrap:wrap;">
                    <span class="stop-time">${stop.time || '시간미정'}</span>
                    ${stop.starred || (w && w.starred) ? `<span class="badge badge-saved">🩷</span>` : ''}
                    ${stop.booked || (w && w.booked) ? `<span class="badge badge-done">확정</span>` : ''}
                    ${w ? `<span class="badge badge-neutral">${w.price}</span>` : ''}
                  </div>
                  <div class="stop-controls" onclick="event.stopPropagation()">
                    <button class="mini-icon-btn" title="위로 이동" ${idx === 0 ? 'disabled' : ''} onclick="window.appActions.moveStop(${d.day}, ${idx}, -1)">↑</button>
                    <button class="mini-icon-btn" title="아래로 이동" ${idx === d.stops.length - 1 ? 'disabled' : ''} onclick="window.appActions.moveStop(${d.day}, ${idx}, 1)">↓</button>
                    <button class="mini-icon-btn" title="수정" onclick="window.appActions.openEditStopModal(${d.day}, '${stop.id}')">✎</button>
                    <button class="mini-icon-btn danger" title="삭제" onclick="window.appActions.deleteStop(${d.day}, '${stop.id}')">✕</button>
                  </div>
                </div>
                <div class="stop-name">${stop.name}</div>
                <p class="stop-desc">${stop.detail || ''}</p>
                ${w && w.warning ? `<div class="warn-text">⚠️ ${w.warning}</div>` : ''}
                ${(stop.bookingUrl || (w && w.bookingUrl)) ? `<div style="margin-top:6px;" onclick="event.stopPropagation()"><a class="ext-link" href="${stop.bookingUrl || w.bookingUrl}" target="_blank" rel="noopener noreferrer">🔗 예약 / 공식 링크 ↗</a></div>` : ''}
              </div>
            </div>
          </div>
        `;
      }).join('')}
    `;
  }

  // --- OFFICIAL WINE GUIDES & REGION EXPLORER ---
  function getWineGuideForRegionName(regionName) {
    const r = String(regionName || '');
    if (r.includes('야라')) return OFFICIAL_WINE_GUIDES.yarra || null;
    if (r.includes('모닝턴')) return OFFICIAL_WINE_GUIDES.mornington || null;
    if (r.includes('벨라린') || r.includes('질롱')) return OFFICIAL_WINE_GUIDES.geelong || null;
    if (r.includes('와이타키')) return OFFICIAL_WINE_GUIDES.waitaki || null;
    if (r.includes('깁스턴') || r.includes('배넉번') || r.includes('크롬웰') || r.includes('와나카') || r.includes('애로우') || r.includes('헤이즈') || r.includes('센트럴')) {
      return OFFICIAL_WINE_GUIDES.central_otago || null;
    }
    return null;
  }

  function getMatchedVarietalProfiles(grapesText) {
    const g = String(grapesText || '').toLowerCase();
    if (!g || !VARIETAL_PROFILES.length) return [];
    const hits = [];
    for (const v of VARIETAL_PROFILES) {
      const k = v.key.toLowerCase();
      const matched = g.includes(k) ||
        (k === '피노 그리' && (g.includes('피노 그리지오') || g.includes('pinot gris') || g.includes('pinot grigio'))) ||
        (k === '카베르네' && g.includes('카베르네')) ||
        (k === '쉬라즈' && (g.includes('시라') || g.includes('syrah')));
      if (matched) hits.push(v);
      if (hits.length >= 2) break;
    }
    return hits;
  }

  function renderOfficialWineGuideCard(guide, defaultOpen = false) {
    if (!guide) return '';
    return `
      <details class="guide-details" ${defaultOpen ? 'open' : ''}>
        <summary>
          <span>🍷 ${guide.name} 공식 와인 가이드</span>
          <span style="font-size:11px; font-weight:600; color:var(--ink-muted);">${guide.sourceLabel} ▾</span>
        </summary>
        <div class="wine-guide-card">
          <div>
            <h3 class="wine-guide-title">${guide.name}</h3>
            <p class="wine-guide-sub">${guide.tagline}</p>
          </div>
          <div class="wine-stat-grid">
            ${(guide.stats || []).map(st => `
              <div class="wine-stat-cell">
                <span class="wine-stat-k">${st.k}</span>
                <span class="wine-stat-v">${st.v}</span>
              </div>
            `).join('')}
          </div>
          <div>
            <div class="wine-section-label">🏔️ 기후 & 토양 (테루아)</div>
            <p class="wine-block-text">${guide.climateSoil}</p>
          </div>
          ${guide.subregions && guide.subregions.length ? `
            <div>
              <div class="wine-section-label">🗺️ 세부 산지(Sub-region) 비교</div>
              <div class="wine-subregion-list">
                ${guide.subregions.map(sr => `
                  <div class="wine-subregion-item">
                    <strong>${sr.name}</strong>${sr.desc}
                  </div>
                `).join('')}
              </div>
            </div>
          ` : ''}
          ${guide.varieties && guide.varieties.length ? `
            <div>
              <div class="wine-section-label">🍇 대표 품종 & 공식 테이스팅 프로필</div>
              <div class="wine-var-list">
                ${guide.varieties.map(v => `
                  <div class="wine-var-row">
                    <strong>${v.name}</strong>${v.profile}
                  </div>
                `).join('')}
              </div>
            </div>
          ` : ''}
          ${guide.tastingTip ? `<div class="wine-tip-box">💡 <strong>셀라도어 시음 팁:</strong> ${guide.tastingTip}</div>` : ''}
          ${guide.officialLinks && guide.officialLinks.length ? `
            <div class="link-row">
              ${guide.officialLinks.map(l => `<a class="ext-link" href="${l.url}" target="_blank" rel="noopener noreferrer">${l.label}</a>`).join('')}
            </div>
          ` : ''}
        </div>
      </details>
    `;
  }

  function renderWineComparisonHub() {
    if (!WINE_COMPARISON.length) return '';
    return `
      <details class="guide-details" open>
        <summary>
          <span>📖 호주·뉴질랜드 공식 와인 산지 비교 & 품종 백과</span>
          <span style="font-size:11px; font-weight:600; color:var(--ink-muted);">Wine Australia · NZ Wine ▾</span>
        </summary>
        <div class="wine-guide-card">
          <div>
            <h3 class="wine-guide-title">호주 vs 뉴질랜드 핵심 산지 한눈에 비교</h3>
            <p class="wine-guide-sub">상단 권역 칩(야라 밸리·모닝턴·깁스턴·크롬웰 등)을 누르면 해당 산지의 공식 상세 가이드가 열립니다.</p>
          </div>
          <div class="wine-comp-wrap">
            <table class="wine-comp-table">
              <thead>
                <tr>
                  <th>산지</th>
                  <th>기후 & 토양</th>
                  <th>피노 누아 · 샤르도네 특징</th>
                </tr>
              </thead>
              <tbody>
                ${WINE_COMPARISON.map(row => `
                  <tr>
                    <td><strong>${row.region}</strong></td>
                    <td>${row.climate}<br /><span style="color:var(--ink-muted);">${row.soil}</span></td>
                    <td><strong>피노:</strong> ${row.pinot}<br /><strong>샤르도네:</strong> ${row.chardonnay}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
          <div>
            <div class="wine-section-label">🍇 주요 품종 아로마 & 페어링 요약</div>
            <div class="wine-var-list">
              ${VARIETAL_PROFILES.slice(0, 6).map(v => `
                <div class="wine-var-row">
                  <strong>${v.label}</strong>
                  향: ${v.aroma}<br />
                  맛: ${v.palate}<br />
                  <span style="color:var(--ink-muted);">🍽️ ${v.pairing}</span>
                </div>
              `).join('')}
            </div>
          </div>
          <div class="link-row">
            <a class="ext-link" href="https://www.australianwine.com/our-places/victoria" target="_blank" rel="noopener noreferrer">Wine Australia (빅토리아 공식) ↗</a>
            <a class="ext-link" href="https://www.nzwine.com/en/media/story/central-otago/" target="_blank" rel="noopener noreferrer">NZ Winegrowers (센트럴 오타고) ↗</a>
            <a class="ext-link" href="https://www.centralotagowine.co/place-subregions" target="_blank" rel="noopener noreferrer">Central Otago Winegrowers ↗</a>
            <a class="ext-link" href="https://www.nzwine.com/en/regions/waitakivalley/" target="_blank" rel="noopener noreferrer">NZ Wine (와이타키 밸리) ↗</a>
          </div>
        </div>
      </details>
    `;
  }

  function classifyPlaceToRegionId(country, regionText, nameText, lat, lng) {
    const r = `${regionText || ''} ${nameText || ''}`;
    if (country === 'au') {
      if (/야라|워버튼|힐스빌|콜드스트림|야라글렌|딕슨|그루예르|Yarra|Healesville|Warburton/i.test(r)) return 'yarra';
      if (/모닝턴|소렌토|드로마나|레드힐|메인리지|케이프|페닌슐라|크리텐든|Mornington|Sorrento|Dromana|Crittenden|Peninsula|Alba/i.test(r)) return 'mornington';
      if (/그레이트\s*오션|벨라린|질롱|12사도|로크아드|아폴로|토키|Bellarine|Geelong|Great Ocean|Lorne|Apollo/i.test(r)) return 'gor';
      if (/시드니|남호주|애들레이드|서호주|Sydney|Adelaide|Perth|SYD/i.test(r)) return 'au-other';
      if (typeof lat === 'number' && lat > -35.5) return 'au-other';
      return 'melbourne';
    }
    if (/깁스턴|Gibbston|Kinross|Brennan|Mt Rosa|Mount Edward|Chard Farm/i.test(r)) return 'gibbston';
    if (/크롬웰|배넉번|벤디고|클라이드|로우번|피사|Cromwell|Bannockburn|Bendigo|Felton|Carrick|Burn Cottage|Mt Difficulty|Te Kano|Cloudy Bay|Quartz Reef|Misha/i.test(r)) return 'cromwell';
    if (/와나카|카드로너|Wanaka|Cardrona|Rippon|Maude|Roys Peak/i.test(r)) return 'wanaka';
    if (/마운트\s*쿡|테카포|푸카키|와이타키|후커|타스만|Mt Cook|Tekapo|Pukaki|Waitaki|Hooker|Tasman|Ostler|Kurow/i.test(r)) return 'mtcook-tekapo';
    if (/피오르드|더니든|카이코우라|말보로|Milford|Fiordland|Dunedin|Kaikoura|Marlborough/i.test(r)) return 'nz-other';
    return 'queenstown';
  }

  function getVisibleExplorerRegions() {
    return EXPLORER_REGIONS.filter(reg => state.countryFilter === 'all' || reg.country === state.countryFilter);
  }

  function isNearPoint(a, b, tol = 0.0028) {
    return Math.abs(a.lat - b.lat) < tol && Math.abs(a.lng - b.lng) < tol;
  }

  function getScheduledDaysForWinery(wineryId) {
    const days = [];
    state.days.forEach(d => {
      if (d.stops.some(s => s.wineryId === wineryId)) days.push(d.day);
    });
    return days;
  }

  function getItemsForExplorerRegion(regionId) {
    const items = [];
    const seenPoints = [];

    // 1. Wineries in this region
    WINERIES.forEach(w => {
      const rid = classifyPlaceToRegionId(w.country, w.region, w.name, w.lat, w.lng);
      if (rid !== regionId) return;
      const liveDays = getScheduledDaysForWinery(w.id);
      const schedDays = liveDays.length ? liveDays : (w.days || []);
      items.push({
        uid: `w:${w.id}`,
        source: 'winery',
        cat: 'winery',
        id: w.id,
        country: w.country,
        name: w.name,
        sub: `${w.type} · ${w.grapes}${w.rating ? ' · ★ ' + w.rating : ''}`,
        desc: w.note,
        extra: `${w.price} · ${w.booking}`,
        warning: w.warning || '',
        lat: w.lat,
        lng: w.lng,
        starred: !!w.starred,
        booked: !!w.booked,
        scheduledDays: schedDays,
        raw: w
      });
      seenPoints.push({ lat: w.lat, lng: w.lng, name: w.name.toLowerCase() });
    });

    // 2. Stays in this region
    STAYS.forEach(st => {
      const rid = classifyPlaceToRegionId(st.country, st.region, st.name, st.lat, st.lng);
      if (rid !== regionId) return;
      const mDays = [];
      state.days.forEach(d => {
        if (d.stops.some(s => isNearPoint(s, st, 0.002))) mDays.push(d.day);
      });
      items.push({
        uid: `st:${st.id}`,
        source: 'stay',
        cat: 'stay',
        id: st.id,
        country: st.country,
        name: st.name,
        sub: `${getStayStatusMeta(st).label} · ${st.days}${st.rating ? ' · ★ ' + st.rating : ''}`,
        desc: st.note,
        extra: st.address,
        warning: '',
        lat: st.lat,
        lng: st.lng,
        starred: false,
        booked: !!st.confirmed,
        scheduledDays: mDays,
        raw: st
      });
      seenPoints.push({ lat: st.lat, lng: st.lng, name: st.name.toLowerCase() });
    });

    // 3. Saved Google Maps places in this region (deduplicated against wineries/stays only)
    const wineryStayPoints = seenPoints.slice();
    SAVED_PLACES.forEach(p => {
      const rid = classifyPlaceToRegionId(p.country, p.region, p.name, p.lat, p.lng);
      if (rid !== regionId) return;
      const dup = wineryStayPoints.some(sp => isNearPoint(sp, p, 0.002));
      if (dup) return;
      const mappedCat = p.cat === '와이너리(추가)' ? 'winery'
        : (p.cat === '맛집·카페·바' ? 'food' : 'activity');
      const liveDays = [];
      state.days.forEach(d => {
        if (d.stops.some(s => isNearPoint(s, p, 0.002))) liveDays.push(d.day);
      });
      const schedDays = liveDays.length ? liveDays : (p.day ? [p.day] : []);
      items.push({
        uid: `sv:${p.id}`,
        source: 'saved',
        cat: mappedCat,
        id: p.id,
        country: p.country,
        name: p.name,
        sub: `${p.region} · ${p.type}${p.rating ? ' · ★ ' + p.rating : ''}`,
        desc: p.personalNote || p.address || '',
        extra: p.address || '',
        warning: '',
        lat: p.lat,
        lng: p.lng,
        starred: true,
        booked: false,
        scheduledDays: schedDays,
        raw: p
      });
      seenPoints.push({ lat: p.lat, lng: p.lng, name: p.name.toLowerCase() });
    });

    // 4. Unique itinerary stops in this region not already listed above
    state.days.forEach(d => {
      d.stops.forEach(s => {
        if (s.wineryId) return;
        const stopCountry = d.country === 'both' ? (s.lng < 160 ? 'au' : 'nz') : d.country;
        const rid = classifyPlaceToRegionId(stopCountry, d.region, s.name, s.lat, s.lng);
        if (rid !== regionId) return;
        if (seenPoints.some(sp => isNearPoint(sp, s, 0.0025))) return;
        const mappedCat = s.kind === 'stay' ? 'stay'
          : (s.kind === 'food' ? 'food'
            : (s.kind === 'winery' ? 'winery' : 'activity'));
        items.push({
          uid: `stop:${d.day}:${s.id}`,
          source: 'stop',
          cat: mappedCat,
          id: s.id,
          dayNum: d.day,
          country: stopCountry,
          name: s.name,
          sub: `Day ${d.day} (${d.date}) · ${s.time || ''}`,
          desc: s.detail || '',
          extra: d.region,
          warning: '',
          lat: s.lat,
          lng: s.lng,
          starred: !!s.starred,
          booked: !!s.booked,
          scheduledDays: [d.day],
          raw: s
        });
        seenPoints.push({ lat: s.lat, lng: s.lng, name: s.name.toLowerCase() });
      });
    });

    return items;
  }

  function getFilteredRegionExplorerItems() {
    const all = getItemsForExplorerRegion(state.explorerRegion);
    if (state.explorerCat === 'all') return all;
    if (state.explorerCat === 'unscheduled') return all.filter(it => !it.scheduledDays.length);
    return all.filter(it => it.cat === state.explorerCat);
  }

  function renderRegionExplorerPills() {
    const wrap = document.getElementById('region-explorer-pills');
    if (!wrap) return;
    const regs = getVisibleExplorerRegions();
    if (regs.length && !regs.some(r => r.id === state.explorerRegion)) {
      state.explorerRegion = regs[0].id;
    }
    wrap.innerHTML = regs.map(reg => {
      const count = getItemsForExplorerRegion(reg.id).length;
      const active = reg.id === state.explorerRegion;
      return `
        <button class="chip ${active ? 'active' : ''}" onclick="window.appActions.selectExplorerRegion('${reg.id}')">
          ${reg.country === 'au' ? '🇦🇺' : '🇳🇿'} ${reg.short} <span style="opacity:0.78;">${count}</span>
        </button>
      `;
    }).join('');
  }

  function renderRegionExplorerLayer() {
    clearMarkerList(regionExplorerMarkers);
    if (!map || state.activeTab !== 'regions') return;
    const items = getFilteredRegionExplorerItems();
    items.forEach(it => {
      if (it.source !== 'stop') return; // winery/stay/saved are already rendered by their own layers
      const isSel = state.selected && state.selected.id === it.id;
      const color = it.cat === 'food' ? '#be185d' : (it.cat === 'stay' ? '#15803d' : '#0f766e');
      const m = new google.maps.Marker({
        position: { lat: it.lat, lng: it.lng },
        map,
        title: `${it.name} (Day ${it.dayNum})`,
        icon: makeDotIcon(color, isSel ? 18 : 13, isSel ? '#1c1917' : '#ffffff'),
        zIndex: isSel ? 950 : 280
      });
      m.addListener('click', () => window.appActions.focusStop(it.dayNum, it.id));
      regionExplorerMarkers.push(m);
    });
  }

  function renderRegionExplorerBody() {
    const wrap = document.getElementById('region-explorer-body');
    if (!wrap) return;
    const reg = EXPLORER_REGIONS.find(r => r.id === state.explorerRegion) || getVisibleExplorerRegions()[0];
    if (!reg) return;

    const allItems = getItemsForExplorerRegion(reg.id);
    const list = getFilteredRegionExplorerItems();
    const counts = {
      winery: allItems.filter(x => x.cat === 'winery').length,
      food: allItems.filter(x => x.cat === 'food').length,
      activity: allItems.filter(x => x.cat === 'activity').length,
      stay: allItems.filter(x => x.cat === 'stay').length
    };
    const wineGuide = reg.wineGuideId ? OFFICIAL_WINE_GUIDES[reg.wineGuideId] : null;

    const catBadge = (cat) => {
      if (cat === 'winery') return '<span class="badge badge-wine">🍷 와이너리</span>';
      if (cat === 'food') return '<span class="badge badge-saved">🍽️ 맛집·카페</span>';
      if (cat === 'stay') return '<span class="badge badge-done">🏡 숙소</span>';
      return '<span class="badge badge-alpine">🥾 관광·자연</span>';
    };

    const clickExpr = (it) => {
      if (it.source === 'winery') return `window.appActions.focusWinery('${it.id}')`;
      if (it.source === 'stay') return `window.appActions.focusStay('${it.id}')`;
      if (it.source === 'saved') return `window.appActions.focusSaved('${it.id}')`;
      return `window.appActions.focusStop(${it.dayNum}, '${it.id}')`;
    };

    const addExpr = (it) => {
      if (it.source === 'winery') return `window.appActions.openAddFromWinery('${it.id}')`;
      if (it.source === 'stay') return `window.appActions.openAddFromStay('${it.id}')`;
      if (it.source === 'saved') return `window.appActions.openAddFromSaved('${it.id}')`;
      return `window.appActions.goToDay(${it.dayNum})`;
    };

    wrap.innerHTML = `
      <div class="region-summary-card">
        <div class="region-summary-head">
          <div>
            <h2 class="region-summary-title">${reg.country === 'au' ? '🇦🇺' : '🇳🇿'} ${reg.name}</h2>
            <p class="region-summary-vibe">${reg.vibe}</p>
          </div>
          <span class="badge badge-neutral">총 ${allItems.length}곳</span>
        </div>
        <div class="region-stat-pills">
          ${counts.winery ? `<span class="badge badge-wine">🍷 와이너리 ${counts.winery}</span>` : ''}
          ${counts.food ? `<span class="badge badge-saved">🍽️ 맛집·카페 ${counts.food}</span>` : ''}
          ${counts.activity ? `<span class="badge badge-alpine">🥾 관광·자연 ${counts.activity}</span>` : ''}
          ${counts.stay ? `<span class="badge badge-done">🏡 숙소 ${counts.stay}</span>` : ''}
        </div>
      </div>

      ${wineGuide ? renderOfficialWineGuideCard(wineGuide, false) : ''}

      <div class="section-head">
        <span>지역 장소 목록 (${list.length}곳 표시 중)</span>
      </div>

      ${!list.length
        ? `<div class="card" style="text-align:center; color:var(--ink-muted); font-size:13px;">선택한 카테고리에 해당하는 장소가 이 지역에 없습니다.</div>`
        : list.map(it => {
            const isSel = state.selected && state.selected.id === it.id;
            const hasCatalog = it.source === 'winery' && WINERY_WINE_LISTS[it.id];
            return `
              <div class="item-card ${isSel ? 'selected' : ''}" onclick="${clickExpr(it)}">
                <div class="stop-top">
                  <div style="display:flex; gap:5px; flex-wrap:wrap; align-items:center;">
                    ${catBadge(it.cat)}
                    ${it.scheduledDays.length
                      ? `<span class="badge badge-wine">Day ${it.scheduledDays.join(',')} 포함</span>`
                      : (it.raw && it.raw.recommendedDays && it.raw.recommendedDays.length
                          ? `<span class="badge badge-alpine">✨ Day ${it.raw.recommendedDays.join('·')} 동선 추천</span>`
                          : `<span class="badge badge-neutral">일정 미배정</span>`)}
                    ${it.starred ? `<span class="badge badge-saved">🩷 맵저장</span>` : ''}
                    ${it.booked ? `<span class="badge badge-done">예약완료</span>` : ''}
                  </div>
                </div>
                <div class="stop-name">${it.name}</div>
                <p class="stop-desc" style="margin-bottom:4px;">${it.sub}</p>
                ${it.desc ? `<p class="stop-desc" style="color:var(--ink);">${it.desc}</p>` : ''}
                ${it.warning ? `<div class="warn-text">⚠️ ${it.warning}</div>` : ''}
                ${hasCatalog ? renderWineryCatalogBlock(it.raw, false, false) : ''}
                <div class="card-add-row" onclick="event.stopPropagation()">
                  <span style="font-size:11.5px; color:var(--ink-muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${it.extra || ''}</span>
                  <button class="ghost-btn" onclick="${addExpr(it)}">
                    ${it.source === 'stop' ? `Day ${it.dayNum} 보기 →` : '+ 일정에 추가'}
                  </button>
                </div>
              </div>
            `;
          }).join('')}
    `;
  }

  // --- OFFICIAL WINERY BOTTLE CATALOG & CELLAR NOTES (WSET) ---
  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function stylePillClass(style) {
    if (style === '레드') return 'red';
    if (style === '화이트') return 'white';
    if (style === '스파클링') return 'sparkling';
    if (style === '로제') return 'rose';
    return 'dessert';
  }

  function getCellarStats() {
    const wishIds = Object.keys(state.wineWishlist).filter(id => state.wineWishlist[id] && BOTTLE_BY_ID[id]);
    const noteIds = Object.keys(state.wineTastings).filter(id => state.wineTastings[id] && BOTTLE_BY_ID[id]);
    let audTotal = 0;
    let nzdTotal = 0;
    let boughtBottles = 0;
    wishIds.forEach(id => {
      const b = BOTTLE_BY_ID[id].bottle;
      if (b.currency === 'AUD') audTotal += (b.priceNum || 0);
      else if (b.currency === 'NZD') nzdTotal += (b.priceNum || 0);
    });
    noteIds.forEach(id => {
      const n = state.wineTastings[id];
      boughtBottles += Number(n.boughtQty || 0);
    });
    const combinedWineryIds = new Set();
    [...wishIds, ...noteIds].forEach(id => {
      if (BOTTLE_BY_ID[id]) combinedWineryIds.add(BOTTLE_BY_ID[id].wineryId);
    });
    return {
      wishCount: wishIds.length,
      noteCount: noteIds.length,
      audTotal,
      nzdTotal,
      boughtBottles,
      wineryCount: combinedWineryIds.size,
      wishIds,
      noteIds
    };
  }

  function updateCellarChipLabel() {
    const chip = document.getElementById('chip-cellar-filter');
    if (!chip) return;
    const st = getCellarStats();
    const total = new Set([...st.wishIds, ...st.noteIds]).size;
    chip.textContent = total > 0 ? `♥ 내 위시·시음 (${total})` : '♥ 내 위시·시음';
  }

  function renderBottleCard(w, bottle, compact = false) {
    const isWish = Boolean(state.wineWishlist[bottle.id]);
    const note = state.wineTastings[bottle.id] || null;
    const sc = stylePillClass(bottle.style);
    const wsetTags = [
      `당도 ${bottle.sweetness}`,
      `산도 ${bottle.acidity}`,
      bottle.tannin && bottle.tannin !== '없음' ? `타닌 ${bottle.tannin}` : null,
      `바디 ${bottle.body}`,
      `여운 ${bottle.finish}`
    ].filter(Boolean);

    return `
      <div class="bottle-card ${isWish ? 'wishlisted' : ''}" onclick="event.stopPropagation()">
        <div class="bottle-top">
          <div class="bottle-name">${escapeHtml(bottle.name)}</div>
          <span class="bottle-price">${escapeHtml(bottle.price)}</span>
        </div>
        <div class="bottle-meta-row">
          <span class="style-pill ${sc}">${escapeHtml(bottle.style)}</span>
          <span>${escapeHtml(bottle.grape)}</span>
          ${bottle.drinkWindow ? `<span>· ⏳ ${escapeHtml(bottle.drinkWindow)}</span>` : ''}
        </div>
        <div class="wset-row">
          ${wsetTags.map(t => `<span class="wset-pill">${escapeHtml(t)}</span>`).join('')}
        </div>
        <div class="bottle-notes">${escapeHtml(bottle.notes)}</div>
        ${bottle.pairing ? `
          <div class="bottle-butler">
            <div>🍽️ ${escapeHtml(bottle.pairing)}</div>
          </div>
        ` : ''}
        ${note ? `
          <div class="user-tasting-box">
            <strong>📝 내 시음 ★${escapeHtml(note.rating)}</strong> · ${escapeHtml(note.wouldBuyAgain || '')}
            ${Number(note.boughtQty || 0) > 0 ? ` · 🛒 ${note.boughtQty}병 (${escapeHtml(note.cellarLocation || '')})` : ''}
            <div style="margin-top:2px; font-size:11px;">WSET: 당도 ${escapeHtml(note.sweetness)} · 산도 ${escapeHtml(note.acidity)}${note.tannin && note.tannin !== '없음' ? ` · 타닌 ${escapeHtml(note.tannin)}` : ''} · 바디 ${escapeHtml(note.body)} · 여운 ${escapeHtml(note.finish)}</div>
            ${note.memo ? `<div style="margin-top:2px;">"${escapeHtml(note.memo)}"</div>` : ''}
          </div>
        ` : ''}
        <div class="bottle-actions">
          <button type="button" class="bottle-btn ${isWish ? 'active-wish' : ''}" onclick="window.appActions.toggleBottleWishlist('${bottle.id}')">
            ${isWish ? '♥ 위시됨' : '♡ 위시 추가'}
          </button>
          <button type="button" class="bottle-btn ${note ? 'active-note' : ''}" onclick="window.appActions.openTastingModal('${w.id}', '${bottle.id}')">
            ${note ? `★${note.rating} 시음 수정` : '📝 WSET 시음 기록'}
          </button>
        </div>
      </div>
    `;
  }

  function renderWineryCatalogBlock(w, defaultOpen = false, compact = false) {
    const cat = WINERY_WINE_LISTS[w.id];
    if (!cat || !cat.wines || !cat.wines.length) return '';
    const wishHere = cat.wines.filter(b => state.wineWishlist[b.id]).length;
    const noteHere = cat.wines.filter(b => state.wineTastings[b.id]).length;
    const prices = cat.wines.map(b => b.priceNum).filter(Boolean);
    const curPrefix = cat.wines[0].currency === 'NZD' ? 'NZ$' : 'A$';
    const priceRange = prices.length ? `${curPrefix}${Math.min(...prices)}–${Math.max(...prices)}` : '';

    const isOpen = defaultOpen || Boolean(state.openCatalogIds[w.id]);

    return `
      <details class="wine-list-details" ${isOpen ? 'open' : ''} ontoggle="window.appActions.onCatalogToggle('${w.id}', this.open)" onclick="event.stopPropagation()">
        <summary>
          <span>🍾 공식 와인 리스트 & 성질 (${cat.wines.length}종${priceRange ? ' · ' + priceRange : ''})</span>
          <span style="font-size:11px; font-weight:600; color:var(--ink-muted);">
            ${wishHere ? `♥${wishHere} ` : ''}${noteHere ? `📝${noteHere} ` : ''}▾
          </span>
        </summary>
        <div class="wine-list-body">
          <div class="wine-list-head">
            <span>${escapeHtml(cat.philosophy || '')}</span>
            ${cat.website ? `<a href="${cat.website}" target="_blank" rel="noopener noreferrer" class="ext-link" style="flex-shrink:0;">공식 ↗</a>` : ''}
          </div>
          ${cat.wines.map(b => renderBottleCard(w, b, compact)).join('')}
        </div>
      </details>
    `;
  }

  function renderCellarSummaryCard() {
    const st = getCellarStats();
    const totalBottlesCataloged = Object.keys(BOTTLE_BY_ID).length;
    const totalWineriesCataloged = Object.keys(WINERY_WINE_LISTS).length;
    const budgetParts = [];
    if (st.audTotal > 0) budgetParts.push(`A$${st.audTotal.toLocaleString()}`);
    if (st.nzdTotal > 0) budgetParts.push(`NZ$${st.nzdTotal.toLocaleString()}`);
    const hasActivity = st.wishCount > 0 || st.noteCount > 0;

    return `
      <div class="cellar-summary-card">
        <div class="cellar-summary-top">
          <div>
            <strong style="font-size:13px; color:var(--wine);">🍾 공식 와인 리스트 & Cellar Notes</strong>
            <div style="font-size:11.5px; color:var(--ink-secondary); margin-top:2px;">
              공식 리스트 탑재 ${totalWineriesCataloged}곳 · 와인 ${totalBottlesCataloged}종(가격·WSET 성질·음용적기·페어링)
            </div>
          </div>
          ${hasActivity ? `
            <button type="button" class="ghost-btn" onclick="window.appActions.copyCellarSummary()">📋 위시·시음 복사</button>
          ` : ''}
        </div>
        <div class="cellar-stats-row">
          <span class="cellar-stat-pill wine">♥ 위시 ${st.wishCount}병</span>
          <span class="cellar-stat-pill alpine">📝 시음 기록 ${st.noteCount}건</span>
          ${st.boughtBottles > 0 ? `<span class="cellar-stat-pill">🛒 구매 ${st.boughtBottles}병</span>` : ''}
          ${budgetParts.length ? `<span class="cellar-stat-pill">예상 위시 예산 ${budgetParts.join(' + ')}</span>` : ''}
        </div>
      </div>
    `;
  }

  function openTastingModal(wineryId, bottleId) {
    const entry = BOTTLE_BY_ID[bottleId];
    if (!entry) return;
    state.tastingEdit = { wineryId: entry.wineryId, bottleId };
    const b = entry.bottle;
    const existing = state.wineTastings[bottleId] || null;

    document.getElementById('tm-heading').textContent = existing ? '📝 WSET 시음 노트 수정' : '📝 WSET 시음 노트 기록';
    document.getElementById('tm-sub').textContent = `${entry.wineryName} · ${b.name} (${b.price})`;

    document.getElementById('tm-rating').value = existing ? String(existing.rating) : '4.5';
    document.getElementById('tm-rebuy').value = existing ? existing.wouldBuyAgain : '꼭 구매';
    document.getElementById('tm-sweetness').value = existing ? existing.sweetness : (b.sweetness || '드라이');
    document.getElementById('tm-acidity').value = existing ? existing.acidity : (b.acidity || '높음');
    document.getElementById('tm-tannin').value = existing ? existing.tannin : (b.tannin || '중간');
    document.getElementById('tm-body').value = existing ? existing.body : (b.body || '중간');
    document.getElementById('tm-finish').value = existing ? existing.finish : (b.finish || '긴 여운');
    document.getElementById('tm-qty').value = existing ? String(existing.boughtQty || 0) : '0';

    const locSel = document.getElementById('tm-location');
    if (existing && existing.cellarLocation) {
      const hasOpt = Array.from(locSel.options).some(o => o.value === existing.cellarLocation);
      if (hasOpt) locSel.value = existing.cellarLocation;
    } else {
      locSel.selectedIndex = 0;
    }
    document.getElementById('tm-memo').value = existing ? (existing.memo || '') : '';

    const delBtn = document.getElementById('tm-delete');
    if (delBtn) delBtn.classList.toggle('hidden', !existing);

    document.getElementById('tasting-modal').classList.remove('hidden');
  }

  function closeTastingModal() {
    state.tastingEdit = null;
    document.getElementById('tasting-modal').classList.add('hidden');
  }

  function refreshWineViewsAfterCellarChange() {
    persistState();
    updateCellarChipLabel();
    if (state.activeTab === 'wineries') renderWineryList();
    if (state.activeTab === 'regions') renderRegionExplorerBody();
    if (state.selected) renderSheet(state.selected);
  }

  // --- WINERIES TAB ---
  function getFilteredWineries() {
    return WINERIES.filter(w => {
      if (state.countryFilter === 'au' && w.country !== 'au') return false;
      if (state.countryFilter === 'nz' && w.country !== 'nz') return false;
      if (state.wineryRegion !== 'all' && w.region !== state.wineryRegion) return false;
      if (state.wineryFilter === 'scheduled' && (!w.days || !w.days.length)) return false;
      if (state.wineryFilter === 'recommended' && !w.isNewRouteRec) return false;
      if (state.wineryFilter === 'cellar') {
        const cat = WINERY_WINE_LISTS[w.id];
        if (!cat || !cat.wines) return false;
        const hasAny = cat.wines.some(b => state.wineWishlist[b.id] || state.wineTastings[b.id]);
        if (!hasAny) return false;
      }
      if (state.wineryFilter === 'starred' && !w.starred) return false;
      if (state.wineryFilter === 'dining' && w.type !== '시음+식사 추천') return false;
      if (state.wineryFilter === 'tasting' && w.type !== '시음 전용') return false;
      if (state.winerySearch.trim()) {
        const q = state.winerySearch.trim().toLowerCase();
        const cat = WINERY_WINE_LISTS[w.id];
        const bottleHay = cat && cat.wines
          ? cat.wines.map(b => `${b.name} ${b.grape} ${b.style} ${b.notes} ${b.price}`).join(' ')
          : '';
        const hay = `${w.name} ${w.region} ${w.grapes} ${w.dining} ${w.note} ${w.booking} ${bottleHay}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderWineryRegionChips() {
    const wrap = document.getElementById('winery-region-chips');
    const regions = ['all', ...new Set(
      WINERIES.filter(w => state.countryFilter === 'all' || w.country === state.countryFilter).map(w => w.region)
    )];
    if (!regions.includes(state.wineryRegion)) state.wineryRegion = 'all';

    wrap.innerHTML = regions.map(r => `
      <button class="chip ${state.wineryRegion === r ? 'active' : ''}" onclick="window.appActions.setWineryRegion('${r}')">
        ${r === 'all' ? '전체 권역' : r}
      </button>
    `).join('');
  }

  function renderWineryList() {
    const list = getFilteredWineries();
    document.getElementById('winery-count-label').textContent = `${list.length}곳 표시 중 (전체 ${WINERIES.length}곳)`;
    updateCellarChipLabel();
    const wrap = document.getElementById('winery-list');

    const cellarBarHtml = renderCellarSummaryCard();
    const guideHtml = state.showWineGuide
      ? (state.wineryRegion !== 'all'
          ? renderOfficialWineGuideCard(getWineGuideForRegionName(state.wineryRegion), true)
          : renderWineComparisonHub())
      : '';

    if (!list.length) {
      const emptyMsg = state.wineryFilter === 'cellar'
        ? '아직 위시하거나 시음 기록을 남긴 와인이 없습니다. 아래 와이너리의 "🍾 공식 와인 리스트"를 열어 ♥ 위시 또는 📝 시음 기록을 추가해 보세요!'
        : '조건에 맞는 와이너리가 없습니다.';
      wrap.innerHTML = `${cellarBarHtml}${guideHtml}<div style="text-align:center; padding:32px 12px; color:var(--ink-muted); font-size:13px; line-height:1.55;">${emptyMsg}</div>`;
      return;
    }

    const autoOpenCatalog = state.wineryFilter === 'cellar' || Boolean(state.winerySearch.trim());

    wrap.innerHTML = cellarBarHtml + guideHtml + list.map(w => {
      const isSel = state.selected && state.selected.kind === 'winery' && state.selected.id === w.id;
      const cat = WINERY_WINE_LISTS[w.id];
      const recBadge = !w.days.length && w.recommendedDays && w.recommendedDays.length
        ? `<span class="badge badge-alpine">✨ Day ${w.recommendedDays.join('·')} 동선 추천</span>`
        : '';
      return `
        <div class="item-card ${isSel ? 'selected' : ''}" onclick="window.appActions.focusWinery('${w.id}')">
          <div class="stop-top">
            <div style="display:flex; gap:5px; flex-wrap:wrap; align-items:center;">
              <span style="font-size:12px; font-weight:600; color:var(--ink-secondary);">${w.country === 'au' ? '🇦🇺' : '🇳🇿'} ${w.region}</span>
              ${w.days.length ? `<span class="badge badge-wine">Day ${w.days.join(',')}</span>` : ''}
              ${recBadge}
              ${w.starred ? `<span class="badge badge-saved">🩷 맵저장</span>` : ''}
              ${w.booked ? `<span class="badge badge-done">예약완료</span>` : ''}
            </div>
            <span style="font-size:12.5px; font-weight:700;">${w.price}</span>
          </div>
          <div class="stop-name">${w.name}</div>
          <p class="stop-desc" style="margin-bottom:4px;">${w.type} · ${w.grapes}${w.rating ? ` · ★ ${w.rating}` : ''}</p>
          <p class="stop-desc" style="color:var(--ink);">${w.note}</p>
          ${w.warning ? `<div class="warn-text">⚠️ ${w.warning}</div>` : ''}
          ${cat ? renderWineryCatalogBlock(w, autoOpenCatalog, false) : ''}
          <div class="card-add-row" onclick="event.stopPropagation()">
            <span style="font-size:11.5px; color:var(--ink-muted);">${w.booking}</span>
            <div style="display:flex; gap:6px; align-items:center;">
              ${w.bookingUrl ? `<a href="${w.bookingUrl}" target="_blank" rel="noopener noreferrer" class="ext-link">🔗 예약 ↗</a>` : ''}
              ${cat && cat.website ? `<a href="${cat.website}" target="_blank" rel="noopener noreferrer" class="ext-link">공식 ↗</a>` : ''}
              <button class="ghost-btn" onclick="window.appActions.openAddFromWinery('${w.id}')">+ ${w.recommendedDays && w.recommendedDays.length && !w.days.length ? 'Day ' + w.recommendedDays[0] + ' 추가' : '일정에 추가'}</button>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  // --- SAVED GOOGLE MAPS LIST + STAYS TAB ---
  function getFilteredSavedPlaces() {
    return SAVED_PLACES.filter(p => {
      if (state.countryFilter === 'au' && p.country !== 'au') return false;
      if (state.countryFilter === 'nz' && p.country !== 'nz') return false;
      if (state.savedCat !== 'all' && p.cat !== state.savedCat) return false;
      if (state.savedSearch.trim()) {
        const q = state.savedSearch.trim().toLowerCase();
        const hay = `${p.name} ${p.region} ${p.cat} ${p.type} ${p.address || ''} ${p.personalNote || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderSavedCatChips() {
    const wrap = document.getElementById('saved-cat-chips');
    const cats = ['all', '맛집·카페·바', '쇼핑·기념품', '온천·액티비티·명소', '와이너리(추가)', '기타 호주·NZ 버킷'];
    wrap.innerHTML = cats.map(c => `
      <button class="chip ${state.savedCat === c ? 'active' : ''}" onclick="window.appActions.setSavedCat('${c}')">
        ${c === 'all' ? '전체 카테고리' : c}
      </button>
    `).join('');
  }

  function renderSavedList() {
    const filterWrap = document.getElementById('saved-filter-wrap');
    const countLabel = document.getElementById('saved-count-label');
    const wrap = document.getElementById('saved-list');

    filterWrap.style.display = state.savedSubtab === 'somsik' ? 'block' : 'none';

    if (state.savedSubtab === 'stays') {
      const list = STAYS.filter(s => state.countryFilter === 'all' || s.country === state.countryFilter);
      const confCount = list.filter(s => s.confirmed).length;
      const pendCount = list.filter(s => !s.confirmed && s.pending).length;
      const candCount = list.length - confCount - pendCount;
      countLabel.textContent = `확정 ${confCount}곳${pendCount ? ` · 가예약 ${pendCount}곳` : ''} · 후보 ${candCount}곳`;

      wrap.innerHTML = list.map(st => {
        const isSel = state.selected && state.selected.kind === 'stay' && state.selected.id === st.id;
        const sm = getStayStatusMeta(st);
        return `
          <div class="item-card ${isSel ? 'selected' : ''}" onclick="window.appActions.focusStay('${st.id}')">
            <div class="stop-top">
              <div style="display:flex; gap:5px; flex-wrap:wrap; align-items:center;">
                <span class="badge ${sm.badge}">${sm.label}</span>
                <span class="badge badge-neutral">${st.country === 'au' ? '🇦🇺' : '🇳🇿'} ${st.region}</span>
              </div>
              <span class="badge badge-alpine">${st.days}</span>
            </div>
            <div class="stop-name">${st.name}</div>
            <p class="stop-desc" style="margin-bottom:4px;">📍 ${st.address}${st.rating ? ` · ★ ${st.rating}` : ''}</p>
            <p class="stop-desc" style="color:var(--ink);">${st.note}</p>
            <div class="card-add-row" onclick="event.stopPropagation()">
              ${st.url ? `<a class="ext-link" href="${st.url}" target="_blank" rel="noopener noreferrer">예약 페이지 ↗</a>` : `<span></span>`}
              <button class="ghost-btn" onclick="window.appActions.openAddFromStay('${st.id}')">+ 일정에 추가</button>
            </div>
          </div>
        `;
      }).join('');
      return;
    }

    const list = getFilteredSavedPlaces();
    countLabel.textContent = `${SAVED_LIST_NAME} 저장 장소 ${list.length}곳`;

    if (!list.length) {
      wrap.innerHTML = `<div style="text-align:center; padding:32px 12px; color:var(--ink-muted); font-size:13px;">조건에 맞는 저장 장소가 없습니다.</div>`;
      return;
    }

    wrap.innerHTML = list.map(p => {
      const isSel = state.selected && state.selected.kind === 'saved' && state.selected.id === p.id;
      return `
        <div class="item-card ${isSel ? 'selected' : ''}" onclick="window.appActions.focusSaved('${p.id}')">
          <div class="stop-top">
            <div style="display:flex; gap:5px; flex-wrap:wrap; align-items:center;">
              <span class="badge badge-saved">🩷 ${p.cat}</span>
              <span style="font-size:12px; color:var(--ink-secondary); font-weight:600;">${p.country === 'au' ? '🇦🇺' : '🇳🇿'} ${p.region}</span>
              ${p.day ? `<span class="badge badge-alpine">Day ${p.day}</span>` : ''}
            </div>
            ${p.rating ? `<span style="font-size:12px; font-weight:700; color:var(--ink-secondary);">★ ${p.rating}</span>` : ''}
          </div>
          <div class="stop-name">${p.name}</div>
          <p class="stop-desc">${p.type}${p.address ? ' · ' + p.address : ''}</p>
          ${p.personalNote ? `<div class="personal-note">💬 ${p.personalNote}</div>` : ''}
          <div class="card-add-row" onclick="event.stopPropagation()">
            <span style="font-size:11.5px; color:var(--ink-muted);">원클릭으로 일정에 넣기</span>
            <button class="ghost-btn" onclick="window.appActions.openAddFromSaved('${p.id}')">+ 일정에 추가</button>
          </div>
        </div>
      `;
    }).join('');
  }

  // --- BOOKINGS & STRATEGY TAB ---
  function renderBookingsTab() {
    const wrap = document.getElementById('bookings-content');
    const items = DEFAULT_CHECKLIST.filter(c => state.countryFilter === 'all' || c.country === state.countryFilter);
    const doneCount = items.filter(c => state.checklist[c.id]).length;
    const pct = items.length ? Math.round((doneCount / items.length) * 100) : 0;
    const strats = REGIONAL_STRATEGIES.filter(s => state.countryFilter === 'all' || s.country === state.countryFilter);

    wrap.innerHTML = `
      <div class="card">
        <div class="stop-top">
          <strong style="font-size:13.5px;">예약 진행 현황</strong>
          <strong style="font-size:13px; color:var(--wine);">${doneCount} / ${items.length} 완료 (${pct}%)</strong>
        </div>
        <div class="progress-track"><div class="progress-fill" style="width:${pct}%;"></div></div>
        <p class="stop-desc" style="margin-top:8px;">체크 상태는 이 기기에 자동 저장됩니다.</p>
      </div>

      <div class="section-head"><span>핵심 예약 체크리스트</span></div>
      ${items.map(c => {
        const checked = Boolean(state.checklist[c.id]);
        return `
          <div class="check-item">
            <label class="check-label">
              <input type="checkbox" ${checked ? 'checked' : ''} onchange="window.appActions.toggleChecklist('${c.id}')" />
              <span class="${checked ? 'check-done' : ''}">${c.country === 'au' ? '🇦🇺' : '🇳🇿'} ${c.label}</span>
            </label>
            <button class="ghost-btn" onclick="window.appActions.goToDay(${c.day})">D${c.day}</button>
          </div>
        `;
      }).join('')}

      <div class="section-head" style="margin-top:8px;"><span>🅿️ 권역별 숙박·주차·동선 전략 (클릭 시 지도 이동)</span></div>
      ${strats.map(s => `
        <div class="item-card" onclick="window.appActions.jumpRegion('${s.jump}')">
          <div class="stop-name" style="margin-top:0;">${s.country === 'au' ? '🇦🇺' : '🇳🇿'} ${s.region}</div>
          <p class="stop-desc" style="color:var(--ink); margin-bottom:4px;"><strong>숙소:</strong> ${s.stay}</p>
          <p class="stop-desc">${s.flow}</p>
          <div class="warn-text">⚠️ ${s.tip}</div>
        </div>
      `).join('')}
    `;
  }

  function renderRegionJumpBar() {
    const bar = document.getElementById('region-jump-bar');
    let presets = REGION_PRESETS.filter(p => state.countryFilter === 'all' || p.country === state.countryFilter);
    if (state.countryFilter === 'all') {
      presets = [
        ...presets.filter(p => p.country === state.mapCountry),
        ...presets.filter(p => p.country !== state.mapCountry)
      ];
    }
    bar.innerHTML = presets.map(p => `
      <button class="map-pill" onclick="window.appActions.jumpRegion('${p.id}')">${p.label}</button>
    `).join('');
  }

  function updateLayerButtons() {
    const cfg = [
      ['layer-route', state.layers.route, 'active-layer'],
      ['layer-wineries', state.layers.wineries, 'active-layer'],
      ['layer-stays', state.layers.stays, 'active-layer-stay'],
      ['layer-saved', state.layers.saved, 'active-layer-saved']
    ];
    cfg.forEach(([id, on, cls]) => {
      const btn = document.getElementById(id);
      if (!btn) return;
      btn.classList.remove('active-layer', 'active-layer-stay', 'active-layer-saved', 'active-layer-alpine');
      if (on) btn.classList.add(cls);
    });
  }

  function updateSwitchCountryBtn() {
    const btn = document.getElementById('btn-switch-country');
    if (btn) btn.textContent = state.mapCountry === 'au' ? '🇳🇿' : '🇦🇺';
    renderRegionJumpBar();
  }

  function updateUIState() {
    document.querySelectorAll('[data-country]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.country === state.countryFilter);
    });
    document.querySelectorAll('[data-tab]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === state.activeTab);
    });
    document.querySelectorAll('[data-savedsub]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.savedsub === state.savedSubtab);
    });
    document.querySelectorAll('[data-wfilter]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.wfilter === state.wineryFilter);
    });
    document.querySelectorAll('[data-rcat]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.rcat === state.explorerCat);
    });
    document.querySelectorAll('[data-mob]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.mob === state.mobileMode);
    });

    document.getElementById('panel-itinerary').classList.toggle('hidden', state.activeTab !== 'itinerary');
    const regPanel = document.getElementById('panel-regions');
    if (regPanel) regPanel.classList.toggle('hidden', state.activeTab !== 'regions');
    document.getElementById('panel-wineries').classList.toggle('hidden', state.activeTab !== 'wineries');
    document.getElementById('panel-saved').classList.toggle('hidden', state.activeTab !== 'saved');
    document.getElementById('panel-bookings').classList.toggle('hidden', state.activeTab !== 'bookings');

    const guideBtn = document.getElementById('btn-wine-guide-toggle');
    if (guideBtn) {
      guideBtn.textContent = state.showWineGuide ? '📖 공식 와인 가이드 ▾' : '📖 공식 와인 가이드';
    }

    const syncBtn = document.getElementById('btn-scroll-sync');
    if (syncBtn) {
      syncBtn.classList.toggle('active-sync', state.scrollMapSync);
      syncBtn.textContent = state.scrollMapSync ? '🧭 지도 연동' : '🧭 연동 꺼짐';
    }

    const ws = document.getElementById('workspace');
    ws.classList.remove('mob-map', 'mob-list');
    if (state.mobileMode === 'map') ws.classList.add('mob-map');
    if (state.mobileMode === 'list') ws.classList.add('mob-list');

    if (map && typeof google !== 'undefined') {
      setTimeout(() => google.maps.event.trigger(map, 'resize'), 60);
    }
  }

  function fitRegionExplorer() {
    const reg = EXPLORER_REGIONS.find(r => r.id === state.explorerRegion);
    const items = getFilteredRegionExplorerItems();
    if (reg) {
      state.mapCountry = reg.country;
      updateSwitchCountryBtn();
    }
    if (items.length) {
      fitPoints(items, reg && reg.zoom ? Math.min(reg.zoom + 1, 14) : 13);
    } else if (reg && map) {
      map.panTo(reg.center);
      map.setZoom(reg.zoom);
    }
  }

  // ---------------------------------------------------------------------------
  // PUBLIC ACTIONS
  // ---------------------------------------------------------------------------
  window.appActions = {
    goToDay(dayNum) {
      state.activeTab = 'itinerary';
      state.activeDay = Number(dayNum);
      state.scrollActiveStopId = null;
      state.scrollOverviewDay = null;
      setMapScrollPill('');
      closeSheet();
      updateUIState();
      renderDayStrip();
      renderItineraryBody();
      const body = document.getElementById('itinerary-body');
      if (body) {
        ignoreItineraryScrollUntil = Date.now() + 360;
        body.scrollTop = 0;
        lastScrollTopByEl.set(body, 0);
      }
      renderAllMapLayers();
      fitActiveDay();
    },
    selectExplorerRegion(regionId) {
      state.explorerRegion = regionId;
      state.explorerCat = 'all';
      updateUIState();
      renderRegionExplorerPills();
      renderRegionExplorerBody();
      closeSheet();
      fitRegionExplorer();
    },
    openDayFromOverview(dayNum) {
      state.overviewMode = false;
      this.goToDay(dayNum);
    },
    focusStop(dayNum, stopId) {
      const d = getDay(dayNum);
      const idx = d.stops.findIndex(s => s.id === stopId);
      if (idx < 0) return;
      const stop = d.stops[idx];
      manualMapHoldUntil = Date.now() + 1400;
      panToPoint(stop.lat, stop.lng, 14, d.mapCountry);
      selectItem({ kind: 'stop', id: stop.id, data: stop, dayNum, order: idx + 1 });
    },
    focusWinery(wineryId) {
      const w = WINERY_BY_ID[wineryId];
      if (!w) return;
      panToPoint(w.lat, w.lng, 14, w.country);
      selectItem({ kind: 'winery', id: w.id, data: w });
    },
    focusStay(stayId) {
      const st = STAYS.find(s => s.id === stayId);
      if (!st) return;
      if (!state.layers.stays) { state.layers.stays = true; updateLayerButtons(); }
      panToPoint(st.lat, st.lng, 14, st.country);
      selectItem({ kind: 'stay', id: st.id, data: st });
    },
    focusSaved(savedId) {
      const p = SAVED_PLACES.find(x => x.id === savedId);
      if (!p) return;
      if (!state.layers.saved) { state.layers.saved = true; updateLayerButtons(); }
      panToPoint(p.lat, p.lng, 15, p.country);
      selectItem({ kind: 'saved', id: p.id, data: p });
    },
    jumpRegion(presetId) {
      const p = REGION_PRESETS.find(x => x.id === presetId);
      if (!p || !map) return;
      state.mapCountry = p.country;
      updateSwitchCountryBtn();
      map.panTo(p.center);
      map.setZoom(p.zoom);
    },
    setWineryRegion(r) {
      state.wineryRegion = r;
      renderWineryRegionChips();
      renderWineryList();
      renderWineryLayer();
      const list = getFilteredWineries();
      if (list.length) fitPoints(list, 12);
    },
    setSavedCat(c) {
      state.savedCat = c;
      renderSavedCatChips();
      renderSavedList();
      renderSavedLayer();
      const list = getFilteredSavedPlaces();
      if (list.length) {
        const core = list.filter(p => p.cat !== '기타 호주·NZ 버킷');
        fitPoints(core.length ? core : list, 13);
      }
    },
    toggleDayStatus(dayNum) {
      const cur = state.dayStatus[dayNum];
      state.dayStatus[dayNum] = cur === '예약 필요'
        ? '가예약(무료취소)'
        : (cur === '가예약(무료취소)' ? '예약 완료' : '예약 필요');
      onScheduleMutated(`Day ${dayNum} 상태 변경 (${state.dayStatus[dayNum]})`);
    },
    toggleChecklist(id) {
      state.checklist[id] = !state.checklist[id];
      persistState();
      renderBookingsTab();
    },
    // --- EDITING & REORDERING ---
    moveStop(dayNum, idx, delta) {
      const d = getDay(dayNum);
      const target = idx + delta;
      if (target < 0 || target >= d.stops.length) return;
      const [moved] = d.stops.splice(idx, 1);
      d.stops.splice(target, 0, moved);
      onScheduleMutated(`Day ${dayNum} 순서 변경`);
    },
    deleteStop(dayNum, stopId) {
      const d = getDay(dayNum);
      const idx = d.stops.findIndex(s => s.id === stopId);
      if (idx < 0) return;
      const removed = d.stops[idx];
      if (!confirm(`"${removed.name}"을(를) Day ${dayNum} 일정에서 삭제할까요?`)) return;
      d.stops.splice(idx, 1);
      if (state.selected && state.selected.id === stopId) closeSheet();
      onScheduleMutated(`Day ${dayNum} 경유지 삭제`);
    },
    onDragStart(e, dayNum, idx) {
      state.dragSource = { dayNum, idx };
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', String(idx));
      if (e.currentTarget) e.currentTarget.classList.add('dragging');
    },
    onDragOver(e) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      if (e.currentTarget) e.currentTarget.classList.add('drag-over');
    },
    onDragLeave(e) {
      if (e.currentTarget) e.currentTarget.classList.remove('drag-over');
    },
    onDrop(e, dayNum, targetIdx) {
      e.preventDefault();
      if (e.currentTarget) e.currentTarget.classList.remove('drag-over');
      if (!state.dragSource || state.dragSource.dayNum !== dayNum) return;
      const fromIdx = state.dragSource.idx;
      state.dragSource = null;
      if (fromIdx === targetIdx) return;
      const d = getDay(dayNum);
      const [moved] = d.stops.splice(fromIdx, 1);
      d.stops.splice(targetIdx, 0, moved);
      onScheduleMutated(`Day ${dayNum} 드래그 순서 변경`);
    },
    onDragEnd(e) {
      state.dragSource = null;
      if (e.currentTarget) e.currentTarget.classList.remove('dragging');
      document.querySelectorAll('.drag-over').forEach(el => el.classList.remove('drag-over'));
    },
    // --- ADD / EDIT MODAL LAUNCHERS ---
    openAddBlank(dayNum) {
      openPlaceModal({ dayNum: dayNum || state.activeDay });
    },
    openEditStopModal(dayNum, stopId) {
      const d = getDay(dayNum);
      const stop = d.stops.find(s => s.id === stopId);
      if (!stop) return;
      openPlaceModal({
        edit: { dayNum, stopId },
        dayNum,
        time: stop.time,
        name: stop.name,
        kind: stop.kind,
        lat: stop.lat,
        lng: stop.lng,
        detail: stop.detail || '',
        wineryId: stop.wineryId,
        starred: stop.starred,
        booked: stop.booked
      });
    },
    openAddFromWinery(wineryId) {
      const w = WINERY_BY_ID[wineryId];
      if (!w) return;
      openPlaceModal({
        dayNum: (w.days && w.days[0]) || (w.recommendedDays && w.recommendedDays[0]) || state.activeDay,
        time: '14:00',
        name: w.name,
        kind: 'winery',
        lat: w.lat,
        lng: w.lng,
        detail: `${w.price} · ${w.dining} · ${w.note}`,
        wineryId: w.id,
        starred: w.starred,
        booked: w.booked
      });
    },
    openAddFromStay(stayId) {
      const st = STAYS.find(s => s.id === stayId);
      if (!st) return;
      openPlaceModal({
        dayNum: state.activeDay,
        time: '15:00',
        name: st.name,
        kind: 'stay',
        lat: st.lat,
        lng: st.lng,
        detail: `${st.address} · ${st.note}`,
        booked: st.confirmed
      });
    },
    openAddFromSaved(savedId) {
      const p = SAVED_PLACES.find(x => x.id === savedId);
      if (!p) return;
      const k = p.cat === '와이너리(추가)' ? 'winery'
        : p.cat === '맛집·카페·바' ? 'food' : 'activity';
      openPlaceModal({
        dayNum: p.day || state.activeDay,
        time: '14:00',
        name: `${p.name} (★${SAVED_LABEL})`,
        kind: k,
        lat: p.lat,
        lng: p.lng,
        detail: p.personalNote || `${p.type} · ${p.address || p.region}`,
        starred: true
      });
    },
    onCatalogToggle(wineryId, isOpen) {
      if (isOpen) state.openCatalogIds[wineryId] = true;
      else delete state.openCatalogIds[wineryId];
    },
    toggleBottleWishlist(bottleId) {
      const entry = BOTTLE_BY_ID[bottleId];
      if (!entry) return;
      state.openCatalogIds[entry.wineryId] = true;
      if (state.wineWishlist[bottleId]) {
        delete state.wineWishlist[bottleId];
        showToast(`위시리스트에서 제거: ${entry.bottle.name}`);
      } else {
        state.wineWishlist[bottleId] = true;
        showToast(`♥ 위시리스트 추가: ${entry.bottle.name} (${entry.bottle.price})`);
      }
      refreshWineViewsAfterCellarChange();
      if (typeof syncCellarToCloud === 'function') syncCellarToCloud();
    },
    openTastingModal(wineryId, bottleId) {
      state.openCatalogIds[wineryId] = true;
      openTastingModal(wineryId, bottleId);
    },
    async copyCellarSummary() {
      const st = getCellarStats();
      const ids = Array.from(new Set([...st.wishIds, ...st.noteIds]));
      if (!ids.length) {
        showToast('복사할 위시·시음 기록이 아직 없습니다.');
        return;
      }
      const lines = [`🍷 ${VAULT_META.brandTitle || 'Travel Planner'} — 와인 위시 & WSET 시음 노트`];
      ids.forEach((id, i) => {
        const e = BOTTLE_BY_ID[id];
        if (!e) return;
        const b = e.bottle;
        const n = state.wineTastings[id];
        const wFlag = state.wineWishlist[id] ? '♥위시' : '';
        const nFlag = n ? `★${n.rating} (${n.wouldBuyAgain}${Number(n.boughtQty) > 0 ? ', 구매 ' + n.boughtQty + '병/' + n.cellarLocation : ''})` : '';
        lines.push(`${i + 1}. [${e.wineryName}] ${b.name} (${b.price}) ${[wFlag, nFlag].filter(Boolean).join(' · ')}`);
        if (n && n.memo) lines.push(`   ↳ ${n.memo}`);
      });
      if (st.audTotal || st.nzdTotal) {
        const parts = [];
        if (st.audTotal) parts.push(`A$${st.audTotal}`);
        if (st.nzdTotal) parts.push(`NZ$${st.nzdTotal}`);
        lines.push(`예상 위시 예산: ${parts.join(' + ')}`);
      }
      const txt = lines.join('\n');
      try {
        await navigator.clipboard.writeText(txt);
        showToast('📋 위시·시음 노트 요약이 복사되었습니다!');
      } catch {
        prompt('아래 요약을 복사하세요:', txt);
      }
    },
    fitActiveDay
  };

  // WSET Tasting Note Modal Listeners
  const tastingForm = document.getElementById('tasting-form');
  if (tastingForm) {
    tastingForm.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!state.tastingEdit) return;
      const { bottleId } = state.tastingEdit;
      const entry = BOTTLE_BY_ID[bottleId];
      state.wineTastings[bottleId] = {
        rating: document.getElementById('tm-rating').value,
        wouldBuyAgain: document.getElementById('tm-rebuy').value,
        sweetness: document.getElementById('tm-sweetness').value,
        acidity: document.getElementById('tm-acidity').value,
        tannin: document.getElementById('tm-tannin').value,
        body: document.getElementById('tm-body').value,
        finish: document.getElementById('tm-finish').value,
        boughtQty: Number(document.getElementById('tm-qty').value || 0),
        cellarLocation: document.getElementById('tm-location').value,
        memo: document.getElementById('tm-memo').value.trim(),
        updatedAt: new Date().toISOString().slice(0, 10)
      };
      closeTastingModal();
      refreshWineViewsAfterCellarChange();
      if (typeof syncCellarToCloud === 'function') syncCellarToCloud();
      showToast(`📝 시음 노트 저장 완료: ${entry ? entry.bottle.name : ''}`);
    });
  }
  const tmClose = document.getElementById('tm-close');
  const tmCancel = document.getElementById('tm-cancel');
  const tmDelete = document.getElementById('tm-delete');
  if (tmClose) tmClose.addEventListener('click', closeTastingModal);
  if (tmCancel) tmCancel.addEventListener('click', closeTastingModal);
  if (tmDelete) {
    tmDelete.addEventListener('click', () => {
      if (!state.tastingEdit) return;
      const { bottleId } = state.tastingEdit;
      delete state.wineTastings[bottleId];
      closeTastingModal();
      refreshWineViewsAfterCellarChange();
      if (typeof syncCellarToCloud === 'function') syncCellarToCloud();
      showToast('시음 기록이 삭제되었습니다.');
    });
  }

  // ---------------------------------------------------------------------------
  // MODAL & FORM EVENT LISTENERS
  // ---------------------------------------------------------------------------
  document.getElementById('place-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const dayNum = Number(document.getElementById('pm-day').value);
    const time = document.getElementById('pm-time').value.trim() || '시간미정';
    const name = document.getElementById('pm-name').value.trim();
    const kind = document.getElementById('pm-kind').value;
    const lat = parseFloat(document.getElementById('pm-lat').value);
    const lng = parseFloat(document.getElementById('pm-lng').value);
    const detail = document.getElementById('pm-detail').value.trim();

    if (!name || Number.isNaN(lat) || Number.isNaN(lng)) {
      document.getElementById('pm-geo-status').textContent = '장소명과 위도/경도를 입력하거나 지도에서 위치를 선택해 주세요.';
      return;
    }

    const d = getDay(dayNum);
    if (state.modalEdit) {
      const stop = d.stops.find(s => s.id === state.modalEdit.stopId);
      if (stop) {
        stop.time = time;
        stop.name = name;
        stop.kind = kind;
        stop.lat = lat;
        stop.lng = lng;
        stop.detail = detail;
      }
      closePlaceModal();
      onScheduleMutated(`Day ${dayNum} 경유지 수정`);
    } else {
      const newStop = {
        id: `custom-${Date.now()}`,
        time,
        name,
        kind,
        lat,
        lng,
        detail,
        wineryId: state.modalMeta.wineryId || undefined,
        starred: state.modalMeta.starred || undefined,
        booked: state.modalMeta.booked || undefined
      };
      d.stops.push(newStop);
      state.activeTab = 'itinerary';
      state.activeDay = dayNum;
      closePlaceModal();
      closeSheet();
      updateUIState();
      onScheduleMutated(`Day ${dayNum}에 "${name}" 추가`);
      fitActiveDay();
    }
  });

  document.getElementById('pm-close').addEventListener('click', closePlaceModal);
  document.getElementById('pm-cancel').addEventListener('click', closePlaceModal);
  document.getElementById('pm-geocode-btn').addEventListener('click', geocodePlaceName);
  document.getElementById('pm-pick-map').addEventListener('click', startMapPick);
  document.getElementById('btn-cancel-pick').addEventListener('click', () => cancelMapPick(true));

  // Excel Sync Modal Listeners
  function openExcelModal() {
    updateSyncIndicators();
    document.getElementById('excel-modal').classList.remove('hidden');
  }
  function closeExcelModal() {
    document.getElementById('excel-modal').classList.add('hidden');
  }

  document.getElementById('btn-excel-modal').addEventListener('click', openExcelModal);
  document.getElementById('em-close').addEventListener('click', closeExcelModal);
  document.getElementById('em-done').addEventListener('click', closeExcelModal);

  document.getElementById('btn-link-local-xlsx').addEventListener('click', async () => {
    if (typeof window.showSaveFilePicker !== 'function') {
      showToast('이 브라우저는 자동 덮어쓰기를 지원하지 않아 .xlsx 파일 다운로드로 저장합니다.', 3200);
      document.getElementById('btn-download-xlsx').click();
      return;
    }
    try {
      localFileHandle = await window.showSaveFilePicker({
        suggestedName: `${EXPORT_PREFIX}.xlsx`,
        types: [{
          description: 'Excel 통합 문서 (.xlsx)',
          accept: { 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['.xlsx'] }
        }]
      });
      await writeWorkbookToLocalHandle();
      state.hasUnsavedExcel = false;
      updateSyncIndicators();
      showToast(`✅ "${localFileHandle.name}" 연결 완료! 이제 변경할 때마다 자동 저장됩니다.`, 3400);
    } catch (err) {
      if (err && err.name !== 'AbortError') {
        showToast('파일 연결에 실패했습니다. 즉시 다운로드를 이용해 주세요.');
      }
    }
  });

  document.getElementById('btn-download-xlsx').addEventListener('click', () => {
    try {
      const wb = buildExcelWorkbook();
      const ymd = new Date().toISOString().slice(0, 10).replace(/-/g, '');
      XLSX.writeFile(wb, `${EXPORT_PREFIX}_${ymd}.xlsx`);
      state.hasUnsavedExcel = false;
      updateSyncIndicators();
      showToast('✅ 4개 시트 엑셀(.xlsx) 파일이 다운로드되었습니다!');
    } catch (err) {
      showToast('엑셀 생성 중 오류가 발생했습니다: ' + err.message);
    }
  });

  document.getElementById('input-import-xlsx').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const buf = await file.arrayBuffer();
      const wb = XLSX.read(buf, { type: 'array' });
      let updatedCount = 0;

      ['호주 여행 일정', '퀸스타운 여행 일정'].forEach(sheetName => {
        const ws = wb.Sheets[sheetName];
        if (!ws) return;
        const rows = XLSX.utils.sheet_to_json(ws);
        rows.forEach(row => {
          const dayStr = String(row['일차'] || '').trim();
          const m = dayStr.match(/Day\s*(\d+)/i);
          if (!m) return;
          const dayNum = Number(m[1]);
          const d = state.days.find(x => x.day === dayNum);
          if (!d) return;
          if (row['당일 숙소']) d.stay = String(row['당일 숙소']);
          if (row['이동·주차 전략']) d.transport = String(row['이동·주차 전략']);
          if (row['방문·마감 시간']) d.timing = String(row['방문·마감 시간']);
          if (row['동선·거리 메모']) d.memo = String(row['동선·거리 메모']);
          if (row['예약 상태']) state.dayStatus[dayNum] = String(row['예약 상태']);
          if (row['경유지_JSON']) {
            try {
              const parsed = JSON.parse(row['경유지_JSON']);
              if (Array.isArray(parsed)) d.stops = parsed;
            } catch {}
          }
          updatedCount++;
        });
      });

      persistState();
      renderDayStrip();
      renderItineraryBody();
      renderAllMapLayers();
      fitActiveDay();
      showToast(`✅ 엑셀에서 ${updatedCount}개 일정을 불러왔습니다!`);
      closeExcelModal();
    } catch (err) {
      showToast('엑셀 파일을 읽는 중 오류가 발생했습니다.');
    } finally {
      e.target.value = '';
    }
  });

  document.getElementById('btn-pull-gsheet').addEventListener('click', async () => {
    await syncFromGoogleSheet(false);
  });

  document.getElementById('btn-push-gsheet').addEventListener('click', async () => {
    try {
      const ok = await pushToGoogleSheet();
      updateSyncIndicators();
      if (ok) {
        state.hasUnsavedExcel = false;
        showToast('✅ 현재 일정을 Google Sheets에 저장했습니다!');
      } else {
        showToast('시트 API가 아직 활성화되지 않았습니다. 최신 Code.gs를 Apps Script에 배포해 주세요.', 3800);
      }
    } catch {
      showToast('구글 시트 저장 중 네트워크 오류가 발생했습니다.');
    }
  });

  document.getElementById('btn-lock-app').addEventListener('click', () => {
    if (!confirm('화면을 잠그고 이 기기의 자동 로그인을 해제할까요?')) return;
    try { localStorage.removeItem(SESSION_KEY_STORAGE); } catch {}
    window.location.reload();
  });

  document.getElementById('btn-copy-gas').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(APPS_SCRIPT_CODE);
      showToast('📋 Google Apps Script 코드가 복사되었습니다!');
    } catch {
      prompt('아래 코드를 복사해 구글 시트 Apps Script에 붙여넣으세요:', APPS_SCRIPT_CODE);
    }
  });

  document.getElementById('btn-reset-all').addEventListener('click', () => {
    if (!confirm('모든 수정사항(추가한 장소, 변경한 순서)을 구글 시트 초기 일정으로 되돌릴까요?')) return;
    state.days = deepClone(DEFAULT_DAYS);
    state.dayStatus = Object.fromEntries(DEFAULT_DAYS.map(d => [d.day, d.status]));
    state.hasUnsavedExcel = false;
    persistState();
    renderDayStrip();
    renderItineraryBody();
    renderAllMapLayers();
    fitActiveDay();
    updateSyncIndicators();
    closeExcelModal();
    showToast('↺ 초기 일정으로 복원되었습니다.');
  });

  // ---------------------------------------------------------------------------
  // NAVIGATION & FILTER LISTENERS
  // ---------------------------------------------------------------------------
  document.querySelectorAll('[data-country]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.countryFilter = btn.dataset.country;
      const vis = getVisibleDays();
      if (!vis.some(d => d.day === state.activeDay)) state.activeDay = vis[0].day;
      updateUIState();
      renderRegionJumpBar();
      renderDayStrip();
      renderItineraryBody();
      renderRegionExplorerPills();
      renderRegionExplorerBody();
      renderWineryRegionChips();
      renderWineryList();
      renderSavedList();
      renderBookingsTab();
      renderAllMapLayers();
      if (state.activeTab === 'regions') fitRegionExplorer();
      else if (state.countryFilter === 'au') window.appActions.jumpRegion('au-all');
      else if (state.countryFilter === 'nz') window.appActions.jumpRegion('nz-all');
      else fitActiveDay();
    });
  });

  document.querySelectorAll('[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.activeTab = btn.dataset.tab;
      state.scrollActiveStopId = null;
      state.scrollOverviewDay = null;
      setMapScrollPill('');
      setChromeCollapsed(false);
      updateUIState();
      renderAllMapLayers();
      if (state.activeTab === 'regions') {
        renderRegionExplorerPills();
        renderRegionExplorerBody();
        fitRegionExplorer();
      } else if (state.activeTab === 'wineries') {
        renderWineryRegionChips();
        renderWineryList();
      } else if (state.activeTab === 'saved') {
        renderSavedCatChips();
        renderSavedList();
      } else if (state.activeTab === 'bookings') {
        renderBookingsTab();
      } else {
        renderItineraryBody();
        fitActiveDay();
      }
    });
  });

  document.querySelectorAll('[data-rcat]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.explorerCat = btn.dataset.rcat;
      updateUIState();
      renderRegionExplorerBody();
      renderRegionExplorerLayer();
    });
  });

  const btnFitRegionExplorer = document.getElementById('btn-fit-region-explorer');
  if (btnFitRegionExplorer) {
    btnFitRegionExplorer.addEventListener('click', fitRegionExplorer);
  }

  const btnWineGuideToggle = document.getElementById('btn-wine-guide-toggle');
  if (btnWineGuideToggle) {
    btnWineGuideToggle.addEventListener('click', () => {
      state.showWineGuide = !state.showWineGuide;
      updateUIState();
      renderWineryList();
    });
  }

  document.querySelectorAll('[data-savedsub]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.savedSubtab = btn.dataset.savedsub;
      updateUIState();
      renderSavedCatChips();
      renderSavedList();
      renderAllMapLayers();
    });
  });

  document.querySelectorAll('[data-mob]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.mobileMode = btn.dataset.mob;
      if (state.mobileMode === 'map') setChromeCollapsed(false);
      updateUIState();
    });
  });

  document.getElementById('btn-overview-toggle').addEventListener('click', () => {
    state.overviewMode = !state.overviewMode;
    state.scrollActiveStopId = null;
    state.scrollOverviewDay = null;
    setMapScrollPill('');
    renderItineraryBody();
    const body = document.getElementById('itinerary-body');
    if (body) {
      ignoreItineraryScrollUntil = Date.now() + 360;
      body.scrollTop = 0;
      lastScrollTopByEl.set(body, 0);
    }
  });

  document.getElementById('winery-search').addEventListener('input', e => {
    state.winerySearch = e.target.value;
    renderWineryList();
    renderWineryLayer();
  });

  document.querySelectorAll('[data-wfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      const f = btn.dataset.wfilter;
      state.wineryFilter = state.wineryFilter === f ? null : f;
      updateUIState();
      renderWineryList();
      renderWineryLayer();
    });
  });

  document.getElementById('btn-fit-wineries').addEventListener('click', () => {
    const list = getFilteredWineries();
    if (list.length) fitPoints(list, 12);
  });

  document.getElementById('saved-search').addEventListener('input', e => {
    state.savedSearch = e.target.value;
    renderSavedList();
    renderSavedLayer();
  });

  ['route', 'wineries', 'stays', 'saved'].forEach(key => {
    document.getElementById(`layer-${key}`).addEventListener('click', () => {
      state.layers[key] = !state.layers[key];
      updateLayerButtons();
      renderAllMapLayers();
    });
  });

  document.getElementById('btn-fit-active').addEventListener('click', () => {
    if (state.activeTab === 'regions') {
      fitRegionExplorer();
    } else if (state.activeTab === 'wineries') {
      const list = getFilteredWineries();
      if (list.length) fitPoints(list, 12);
    } else if (state.activeTab === 'saved' && state.savedSubtab === 'stays') {
      const list = STAYS.filter(s => s.country === state.mapCountry);
      if (list.length) fitPoints(list, 12);
    } else {
      fitActiveDay();
    }
  });

  document.getElementById('btn-map-type').addEventListener('click', () => {
    if (!map) return;
    state.mapStyleIdx = (state.mapStyleIdx + 1) % MAP_MODES.length;
    const mode = MAP_MODES[state.mapStyleIdx];
    map.setMapTypeId(mode.typeId);
    map.setOptions({ styles: mode.styles });
    const btn = document.getElementById('btn-map-type');
    btn.textContent = mode.label;
    btn.title = mode.title;
  });

  document.getElementById('btn-switch-country').addEventListener('click', () => {
    const next = state.mapCountry === 'au' ? 'nz' : 'au';
    window.appActions.jumpRegion(next === 'au' ? 'au-all' : 'nz-all');
  });

  document.getElementById('sheet-close').addEventListener('click', closeSheet);

  // Initial static render
  renderRegionJumpBar();
  renderDayStrip();
  renderItineraryBody();
  renderRegionExplorerPills();
  renderRegionExplorerBody();
  renderWineryRegionChips();
  renderWineryList();
  renderSavedCatChips();
  renderSavedList();
  renderBookingsTab();
  updateLayerButtons();
  updateSwitchCountryBtn();
  bindScrollExperience();
  updateSyncIndicators();
  updateUIState();
  syncFromGoogleSheet(true);
  }
})();
