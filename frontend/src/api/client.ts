export interface LayerFlags {
  layer1_surface: boolean;
  layer2_midwater: boolean;
  layer3_bathyal: boolean;
  layer4_abyssal: boolean;
}

export interface SessionState {
  session_id: string;
  workbench_token: string;
  unlocked_stage: number;
  stage_token: string;
  solved: boolean;
  flag: string | null;
  layers: LayerFlags;
  competition_scope?: string;
}

const STORAGE_KEY = "pelagic_workbench_auth_v1";

function loadStoredAuth(): { session_id: string; workbench_token: string } | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed.session_id && parsed.workbench_token) return parsed;
  } catch {
    // ignore storage errors
  }
  return null;
}

function saveStoredAuth(session_id: string, workbench_token: string): void {
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ session_id, workbench_token }));
  } catch {
    // ignore storage errors
  }
}

export class ApiError extends Error {
  status: number;
  retryAfter?: string;
  constructor(status: number, message: string, retryAfter?: string) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

// Self-contained pure-JS SHA-256 Web Worker script (works on both HTTP LAN and HTTPS)
const POW_WORKER_SRC = `
function sha256Hex(ascii) {
  function rightRotate(v, amount) { return (v >>> amount) | (v << (32 - amount)); }
  var mathPow = Math.pow, maxWord = mathPow(2, 32), i, j, result = '';
  var words = [], asciiBitLength = ascii.length * 8;
  var hash = sha256Hex.h = sha256Hex.h || [], k = sha256Hex.k = sha256Hex.k || [];
  var primeCounter = k.length, isComposite = {};
  for (var candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
      hash[primeCounter] = (mathPow(candidate, .5) * maxWord) | 0;
      k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  ascii += '\\x80';
  while (ascii.length % 64 - 56) ascii += '\\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << ((3 - i) % 4) * 8;
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  for (j = 0; j < words.length;) {
    var w = words.slice(j, j += 16), oldHash = hash;
    hash = hash.slice(0, 8);
    for (i = 0; i < 64; i++) {
      var w15 = w[i - 15], w2 = w[i - 2], a = hash[0], e = hash[4];
      var temp1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
        + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i]
        + (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
        + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
      var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
        + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash = [(temp1 + temp2) | 0].concat(hash);
      hash[4] = (hash[4] + temp1) | 0;
    }
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }
  for (i = 0; i < 8; i++) {
    for (j = 3; j + 1; j--) {
      var b = (hash[i] >> (j * 8)) & 255;
      result += ((b < 16) ? 0 : '') + b.toString(16);
    }
  }
  return result;
}
self.onmessage = function(ev) {
  var sid = ev.data.sid, nonce = ev.data.nonce, diff = ev.data.difficulty || 4;
  var prefix = '0'.repeat(diff);
  var counter = 0;
  while (true) {
    if (sha256Hex(sid + ':' + nonce + ':' + counter).startsWith(prefix)) {
      self.postMessage(nonce + ':' + counter);
      return;
    }
    counter++;
  }
};
`;

function solvePowInWorker(sid: string, nonce: string, difficulty: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const blob = new Blob([POW_WORKER_SRC], { type: "application/javascript" });
    const url = URL.createObjectURL(blob);
    const worker = new Worker(url);
    worker.onmessage = (ev) => {
      worker.terminate();
      URL.revokeObjectURL(url);
      resolve(String(ev.data));
    };
    worker.onerror = (err) => {
      worker.terminate();
      URL.revokeObjectURL(url);
      reject(err);
    };
    worker.postMessage({ sid, nonce, difficulty });
  });
}

async function fetchAndSolvePoW(auth: SessionState): Promise<string> {
  const challenge = await apiFetch<{ nonce: string; difficulty: number }>(
    "/api/security/pow-challenge",
    { method: "GET" },
    auth
  );
  return solvePowInWorker(auth.session_id, challenge.nonce, challenge.difficulty);
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  auth?: { session_id: string; workbench_token: string; stage_token?: string }
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (auth) {
    headers.set("X-Session-Id", auth.session_id);
    headers.set("X-Workbench-Token", auth.workbench_token);
    if (auth.stage_token) headers.set("X-Stage-Token", auth.stage_token);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data.detail) detail = data.detail;
    } catch {
      // ignore parse failure
    }
    throw new ApiError(res.status, detail, res.headers.get("Retry-After") || undefined);
  }
  return (await res.json()) as T;
}

export async function initWorkbenchSession(): Promise<SessionState> {
  const stored = loadStoredAuth();
  const headers: Record<string, string> = {};
  if (stored) {
    headers["X-Session-Id"] = stored.session_id;
    headers["X-Workbench-Token"] = stored.workbench_token;
  }
  const data = await apiFetch<SessionState>("/api/session/init", {
    method: "POST",
    headers,
  });
  saveStoredAuth(data.session_id, data.workbench_token);
  return data;
}

export async function resetWorkbenchSession(auth: SessionState): Promise<SessionState> {
  const pow = await fetchAndSolvePoW(auth);
  const res = await apiFetch<Omit<SessionState, "workbench_token">>(
    "/api/session/reset",
    {
      method: "POST",
      headers: { "X-PoW-Solution": pow },
    },
    auth
  );
  return { ...res, workbench_token: auth.workbench_token };
}

export async function submitStageAnswers(
  auth: SessionState,
  stage: number,
  answers: Record<string, string>
) {
  const pow = await fetchAndSolvePoW(auth);
  return apiFetch<{
    accepted: boolean;
    stage: number;
    message: string;
    unlocked_stage: number;
    stage_token: string;
    solved?: boolean;
    flag?: string;
    layers?: LayerFlags;
  }>(
    "/api/stage/submit",
    {
      method: "POST",
      headers: { "X-PoW-Solution": pow },
      body: JSON.stringify({
        stage,
        stage_token: auth.stage_token,
        answers,
      }),
    },
    auth
  );
}

export async function postToolQuery<T>(auth: SessionState, path: string, body: unknown): Promise<T> {
  return apiFetch<T>(
    path,
    {
      method: "POST",
      body: JSON.stringify(body),
    },
    auth
  );
}

export async function getToolResource<T>(auth: SessionState, path: string): Promise<T> {
  return apiFetch<T>(path, { method: "GET" }, auth);
}

export async function fetchVisualProofBlobUrl(auth: SessionState): Promise<string> {
  const res = await fetch("/api/layer3/visual-proof", {
    method: "GET",
    headers: {
      "X-Session-Id": auth.session_id,
      "X-Workbench-Token": auth.workbench_token,
      "X-Stage-Token": auth.stage_token,
    },
  });
  if (!res.ok) {
    throw new ApiError(res.status, `Visual checkpoint fetch failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  return URL.createObjectURL(blob);
}

export async function downloadArtifactBlob(auth: SessionState, filename: string): Promise<void> {
  const pow = await fetchAndSolvePoW(auth);
  const res = await fetch(`/api/layer4/download/${encodeURIComponent(filename)}`, {
    method: "GET",
    headers: {
      "X-Session-Id": auth.session_id,
      "X-Workbench-Token": auth.workbench_token,
      "X-Stage-Token": auth.stage_token,
      "X-PoW-Solution": pow,
    },
  });
  if (!res.ok) {
    throw new ApiError(res.status, `Download failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
