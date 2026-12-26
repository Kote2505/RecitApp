// Cloudflare Pages Function: /api/tts
// Deterministic Neural TTS using Microsoft Edge Read-Aloud protocol (zero LLM/AI, zero API key)

const TRUSTED_CLIENT_TOKEN = '6A5AA1D4EAFF4E9FB37E23D68491D6F4';
const CHROMIUM_FULL_VERSION = '143.0.3650.75';
const EDGE_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0';
const EDGE_ORIGIN = 'chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold';
const WIN_EPOCH_OFFSET_SEC = 11644473600;

export const VOICE_CATALOG = {
  fr: [
    { id: 'fr-FR-DeniseNeural', label: 'Denise (FR · Femme, claire)', lang: 'fr-FR' },
    { id: 'fr-FR-HenriNeural', label: 'Henri (FR · Homme, posé)', lang: 'fr-FR' },
    { id: 'fr-FR-EloiseNeural', label: 'Éloïse (FR · Jeune, douce)', lang: 'fr-FR' },
    { id: 'fr-FR-YvetteNeural', label: 'Yvette (FR · Poésie, posée)', lang: 'fr-FR' },
    { id: 'fr-FR-VivienneMultilingualNeural', label: 'Vivienne (FR · Naturelle)', lang: 'fr-FR' }
  ],
  ar: [
    { id: 'ar-JO-TaimNeural', label: 'Taim (AR · Homme, Fusha naturel)', lang: 'ar-JO' },
    { id: 'ar-SA-HamedNeural', label: 'Hamed (AR · Homme, Fusha clair)', lang: 'ar-SA' },
    { id: 'ar-AE-HamdanNeural', label: 'Hamdan (AR · Homme, Golfe Fusha)', lang: 'ar-AE' },
    { id: 'ar-EG-ShakirNeural', label: 'Shakir (AR · Homme, posé)', lang: 'ar-EG' },
    { id: 'ar-SA-ZariyahNeural', label: 'Zariyah (AR · Femme, Fusha)', lang: 'ar-SA' },
    { id: 'ar-AE-FatimaNeural', label: 'Fatima (AR · Femme, Fusha)', lang: 'ar-AE' },
    { id: 'ar-JO-SanaNeural', label: 'Sana (AR · Femme, douce)', lang: 'ar-JO' },
    { id: 'ar-MA-JamalNeural', label: 'Jamal (AR · Homme, Maroc)', lang: 'ar-MA' },
    { id: 'ar-EG-SalmaNeural', label: 'Salma (AR · Femme, expressive)', lang: 'ar-EG' }
  ],
  en: [
    { id: 'en-US-AriaNeural', label: 'Aria (EN · Female, warm)', lang: 'en-US' },
    { id: 'en-US-GuyNeural', label: 'Guy (EN · Male, clear)', lang: 'en-US' },
    { id: 'en-US-JennyNeural', label: 'Jenny (EN · Female, soft)', lang: 'en-US' }
  ]
};

const ALLOWED_VOICES = new Map(
  Object.values(VOICE_CATALOG).flat().map((v) => [v.id, v])
);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type'
};

function randomHex32() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function generateSecMsGec(clockSkewSec = 0) {
  const unixSec = Math.floor(Date.now() / 1000 + clockSkewSec);
  const winSec = unixSec + WIN_EPOCH_OFFSET_SEC;
  const roundedSec = winSec - (winSec % 300);
  const ticks = `${roundedSec}0000000`;
  const data = new TextEncoder().encode(`${ticks}${TRUSTED_CLIENT_TOKEN}`);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function escapeXml(str) {
  return String(str)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeTtsText(text, lang) {
  let s = String(text || '')
    .replace(/[\u200B-\u200F\u202A-\u202E\u061C\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (String(lang || '').toLowerCase().startsWith('ar')) {
    // Preserve standard MSA harakat (\u064B-\u0652), strip exotic Quranic pause marks, tatweel, and dagger alif
    s = s
      .replace(/ٱ/g, 'ا')
      .replace(/[\u0610-\u061A\u0640\u0670\u06D6-\u06ED\u06DD]/g, '');
  }
  return s;
}

function pickVoice(lang, requestedVoice) {
  if (requestedVoice) {
    if (ALLOWED_VOICES.has(requestedVoice)) {
      return ALLOWED_VOICES.get(requestedVoice);
    }
    const m = /^([a-z]{2}-[A-Z]{2})-[A-Za-z0-9]+Neural$/.exec(requestedVoice);
    if (m) {
      return { id: requestedVoice, label: requestedVoice, lang: m[1] };
    }
  }
  const short = String(lang || 'fr').slice(0, 2).toLowerCase();
  const list = VOICE_CATALOG[short] || VOICE_CATALOG.fr;
  return list[0];
}

function buildSsml(text, voiceObj, tone) {
  const isStory = tone === 'story';
  const rate = isStory ? '+0%' : '-5%';
  const clean = sanitizeTtsText(text, voiceObj.lang);
  const escaped = escapeXml(clean);

  // Note: Edge ReadAloud rejects <break> XML tags in SSML (causes close/403 fallback),
  // and +0Hz pitch keeps neural Arabic voices natural without metallic pitch-shift artifacts.
  return (
    `<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='${voiceObj.lang}'>` +
    `<voice name='${voiceObj.id}'>` +
    `<prosody pitch='+0Hz' rate='${rate}' volume='+0%'>${escaped}</prosody>` +
    `</voice></speak>`
  );
}

function edgeTimestamp() {
  return new Date().toUTCString().replace('GMT', 'GMT+0000 (Coordinated Universal Time)');
}

async function openEdgeWebSocket(endpointUrl, useSubscriptionKey, clockSkewSec = 0) {
  const connectId = randomHex32();
  const secMsGec = await generateSecMsGec(clockSkewSec);
  const params = new URLSearchParams({
    ConnectionId: connectId,
    'Sec-MS-GEC': secMsGec,
    'Sec-MS-GEC-Version': `1-${CHROMIUM_FULL_VERSION}`
  });
  if (useSubscriptionKey) {
    params.set('Ocp-Apim-Subscription-Key', TRUSTED_CLIENT_TOKEN);
  } else {
    params.set('TrustedClientToken', TRUSTED_CLIENT_TOKEN);
  }

  const resp = await fetch(`${endpointUrl}?${params.toString()}`, {
    headers: {
      Upgrade: 'websocket',
      'User-Agent': EDGE_UA,
      Origin: EDGE_ORIGIN,
      'Accept-Encoding': 'gzip, deflate, br',
      'Accept-Language': 'en-US,en;q=0.9,fr;q=0.8,ar;q=0.8'
    }
  });

  if (!resp.webSocket) {
    const serverDate = resp.headers.get('Date');
    const err = new Error(`WebSocket upgrade failed (${resp.status})`);
    err.status = resp.status;
    err.serverDate = serverDate;
    throw err;
  }

  resp.webSocket.accept();
  return resp.webSocket;
}

async function synthesizeWithSocket(ws, ssml) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const reqId = randomHex32();
    const ts = edgeTimestamp();
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { ws.close(1000, 'timeout'); } catch {}
      reject(new Error('TTS synthesis timeout'));
    }, 15000);

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(1000, 'done'); } catch {}
      if (err) {
        reject(err);
      } else {
        const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
        if (total === 0) {
          reject(new Error('Empty audio received from TTS service'));
          return;
        }
        const out = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          out.set(c, offset);
          offset += c.byteLength;
        }
        resolve(out);
      }
    };

    ws.addEventListener('message', (event) => {
      if (typeof event.data === 'string') {
        if (event.data.includes('Path:turn.end')) {
          finish(null);
        }
        return;
      }
      Promise.resolve(event.data instanceof ArrayBuffer ? event.data : event.data.arrayBuffer?.())
        .then((buf) => {
          if (!buf || buf.byteLength < 2) return;
          const view = new DataView(buf);
          const headerLen = view.getUint16(0, false);
          if (2 + headerLen >= buf.byteLength) return;
          const headerStr = new TextDecoder().decode(new Uint8Array(buf, 2, headerLen));
          if (headerStr.includes('Path:audio')) {
            chunks.push(new Uint8Array(buf, 2 + headerLen));
          }
        })
        .catch(() => {});
    });

    ws.addEventListener('error', () => finish(new Error('TTS WebSocket error')));
    ws.addEventListener('close', (ev) => {
      if (!settled) {
        if (chunks.length > 0 && ev.code === 1000) finish(null);
        else finish(new Error(`TTS WebSocket closed (${ev.code})`));
      }
    });

    const configMsg =
      `X-Timestamp:${ts}\r\n` +
      `Content-Type:application/json; charset=utf-8\r\n` +
      `Path:speech.config\r\n\r\n` +
      JSON.stringify({
        context: {
          synthesis: {
            audio: {
              metadataoptions: { sentenceBoundaryEnabled: 'false', wordBoundaryEnabled: 'false' },
              outputFormat: 'audio-24khz-48kbitrate-mono-mp3'
            }
          }
        }
      });

    const ssmlMsg =
      `X-RequestId:${reqId}\r\n` +
      `Content-Type:application/ssml+xml\r\n` +
      `X-Timestamp:${ts}\r\n` +
      `Path:ssml\r\n\r\n` +
      ssml;

    ws.send(configMsg);
    ws.send(ssmlMsg);
  });
}

function stripArabicDiacritics(text) {
  return String(text || '').replace(/[\u064B-\u065F]/g, '');
}

async function tryEndpointTts(attempt, ssml) {
  try {
    const ws = await openEdgeWebSocket(attempt.url, attempt.useKey, attempt.skew);
    return await synthesizeWithSocket(ws, ssml);
  } catch (err) {
    if (err && err.status === 403 && err.serverDate) {
      const srvMs = Date.parse(err.serverDate);
      if (Number.isFinite(srvMs)) {
        const skew = Math.round((srvMs - Date.now()) / 1000);
        if (Math.abs(skew) > 30) {
          const wsRetry = await openEdgeWebSocket(attempt.url, attempt.useKey, skew);
          return await synthesizeWithSocket(wsRetry, ssml);
        }
      }
    }
    throw err;
  }
}

async function synthesizeEdgeTts(text, lang, tone, voice) {
  const voiceObj = pickVoice(lang, voice);
  const ssmlList = [buildSsml(text, voiceObj, tone)];
  if (voiceObj.lang.toLowerCase().startsWith('ar')) {
    const plainAr = stripArabicDiacritics(text);
    if (plainAr && plainAr !== text) {
      ssmlList.push(buildSsml(plainAr, voiceObj, tone));
    }
  }

  const attempts = [
    { url: 'https://api.msedgeservices.com/tts/cognitiveservices/websocket/v1', useKey: true, skew: 0 },
    { url: 'https://speech.platform.bing.com/consumer/speech/synthesize/readaloud/edge/v1', useKey: false, skew: 0 }
  ];

  let firstMeaningfulErr = null;
  let lastErr = null;
  for (const ssml of ssmlList) {
    for (const attempt of attempts) {
      try {
        return await tryEndpointTts(attempt, ssml);
      } catch (err) {
        lastErr = err;
        if (!firstMeaningfulErr && (!err.status || err.status !== 403)) {
          firstMeaningfulErr = err;
        }
      }
    }
  }
  throw firstMeaningfulErr || lastErr || new Error('TTS synthesis unavailable');
}

export async function onRequest(context) {
  const { request } = context;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method === 'GET') {
    return new Response(JSON.stringify({ ok: true, voices: VOICE_CATALOG }), {
      status: 200,
      headers: { ...CORS_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=3600' }
    });
  }

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
    });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON body' }), {
      status: 400,
      headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
    });
  }

  const rawText = String(body?.text || '').trim();
  const lang = String(body?.lang || 'fr-FR').trim();
  const tone = body?.tone === 'story' ? 'story' : 'recitation';
  const voice = body?.voice ? String(body.voice).trim() : '';
  const text = sanitizeTtsText(rawText, lang);

  if (!text || text.length > 2500) {
    return new Response(JSON.stringify({ error: 'Text must be between 1 and 2500 characters' }), {
      status: 400,
      headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
    });
  }

  try {
    const mp3Bytes = await synthesizeEdgeTts(text, lang, tone, voice);
    return new Response(mp3Bytes, {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        'Content-Type': 'audio/mpeg',
        'Cache-Control': 'no-store'
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err?.message || 'TTS failed' }), {
      status: 502,
      headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
    });
  }
}
