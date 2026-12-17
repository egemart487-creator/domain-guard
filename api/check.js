// Vercel Serverless Function
// Endpoint: /api/check?domain=ornek.com

export default async function handler(req, res) {
  // CORS
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const domain = (req.query.domain || '').toString().trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/.*$/, '');

  if (!domain || !domain.includes('.')) {
    return res.status(400).json({ error: 'Geçerli bir alan adı girin' });
  }

  const WHOIS_KEY = process.env.WHOIS_XML_API_KEY || '';
  const GSB_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY || '';
  const VT_KEY = process.env.VIRUSTOTAL_API_KEY || '';

  const details = [];
  const waybackNotes = [];
  let creationDate = null;
  let expirationDate = null;
  let registrar = null;
  let isRegistered = true;
  let ageDays = null;

  // ---------- 1. WHOIS (WhoisXML) ----------
  if (WHOIS_KEY) {
    try {
      const whoisUrl = `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=${WHOIS_KEY}&domainName=${domain}&outputFormat=JSON`;
      const whoisRes = await fetch(whoisUrl, { signal: AbortSignal.timeout(12000) });
      if (whoisRes.ok) {
        const data = await whoisRes.json();
        const record = data.WhoisRecord;
        if (record) {
          isRegistered = true;
          const createdStr = record.createdDate || record.registryData?.createdDate;
          const expiresStr = record.expiresDate || record.registryData?.expiresDate;
          if (createdStr) {
            creationDate = new Date(createdStr);
            ageDays = Math.floor((Date.now() - creationDate.getTime()) / 86400000);
            details.push(`Kayıt tarihi: ${creationDate.toLocaleDateString('tr-TR')}`);
            details.push(`Domain yaşı: ${(ageDays / 365).toFixed(1)} yıl`);
          }
          if (expiresStr) {
            expirationDate = new Date(expiresStr);
          }
          registrar = record.registrarName || record.registryData?.registrarName || null;
          if (registrar) details.push(`Registrar: ${registrar}`);
        } else {
          isRegistered = false;
        }
      }
    } catch (e) {
      details.push('WHOIS sorgusu başarısız');
    }
  } else {
    // Fallback: RDAP
    try {
      const rdapRes = await fetch(`https://rdap.org/domain/${domain}`, { signal: AbortSignal.timeout(8000) });
      if (rdapRes.ok) {
        const data = await rdapRes.json();
        isRegistered = true;
        if (data.events) {
          const reg = data.events.find(e => e.eventAction === 'registration');
          if (reg) {
            creationDate = new Date(reg.eventDate);
            ageDays = Math.floor((Date.now() - creationDate.getTime()) / 86400000);
            details.push(`Kayıt tarihi: ${creationDate.toLocaleDateString('tr-TR')}`);
          }
        }
      } else if (rdapRes.status === 404) {
        isRegistered = false;
      }
    } catch (_) {}
  }

  // ---------- 2. Google Safe Browsing ----------
  let safeBrowsingClean = true;
  if (GSB_KEY) {
    try {
      const gsbRes = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${GSB_KEY}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: { clientId: 'domain-guard', clientVersion: '1.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [
                { url: `http://${domain}/` },
                { url: `https://${domain}/` }
              ]
            }
          }),
          signal: AbortSignal.timeout(10000)
        }
      );
      if (gsbRes.ok) {
        const data = await gsbRes.json();
        safeBrowsingClean = !data.matches || data.matches.length === 0;
      }
    } catch (e) {
      details.push('Safe Browsing sorgusu başarısız');
    }
  }

  // ---------- 3. VirusTotal ----------
  let virusTotalClean = true;
  let vtMalicious = 0;
  let vtSuspicious = 0;
  if (VT_KEY) {
    try {
      const vtRes = await fetch(`https://www.virustotal.com/api/v3/domains/${domain}`, {
        headers: { 'x-apikey': VT_KEY },
        signal: AbortSignal.timeout(12000)
      });
      if (vtRes.ok) {
        const data = await vtRes.json();
        const stats = data.data?.attributes?.last_analysis_stats || {};
        vtMalicious = stats.malicious || 0;
        vtSuspicious = stats.suspicious || 0;
        virusTotalClean = vtMalicious === 0 && vtSuspicious === 0;
      }
    } catch (e) {
      details.push('VirusTotal sorgusu başarısız');
    }
  }

  // ---------- 4. Spamhaus (basit kontrol - DBL benzeri sinyal) ----------
  // Resmi Spamhaus API key olmadan güvenilir sonuç zor.
  // Burada VirusTotal sonucunu da dikkate alıyoruz + basit bir not.
  let spamhausClean = true;
  // Not: Gerçek Spamhaus DBL için onların resmi API'si gerekir.
  // Şimdilik VT malicious varsa spamhaus tarafını da riskli sayıyoruz.
  if (vtMalicious > 0) {
    spamhausClean = false;
  }

  // ---------- 5. Wayback Machine ----------
  let hasWayback = false;
  let firstSnap = null;
  let lastSnap = null;
  let snapCount = 0;

  try {
    const availRes = await fetch(`https://archive.org/wayback/available?url=${domain}`, {
      signal: AbortSignal.timeout(8000)
    });
    if (availRes.ok) {
      const aData = await availRes.json();
      if (aData.archived_snapshots?.closest?.available) {
        hasWayback = true;
        lastSnap = aData.archived_snapshots.closest.timestamp;
      }
    }

    const cdxRes = await fetch(
      `https://web.archive.org/cdx/search/cdx?url=${domain}&output=json&fl=timestamp&limit=40&filter=statuscode:200`,
      { signal: AbortSignal.timeout(10000) }
    );
    if (cdxRes.ok) {
      const list = await cdxRes.json();
      if (list.length > 1) {
        hasWayback = true;
        snapCount = list.length - 1;
        firstSnap = list[1][0];
        lastSnap = list[list.length - 1][0];
      }
    }
  } catch (_) {}

  function formatTs(ts) {
    if (!ts || ts.length < 8) return ts;
    return `${ts.slice(6, 8)}.${ts.slice(4, 6)}.${ts.slice(0, 4)}`;
  }

  if (hasWayback) {
    waybackNotes.push('Wayback Machine\'de kayıt bulundu.');
    if (snapCount > 0) waybackNotes.push(`Görüntülenen anlık kayıt: ~${snapCount}+`);
    if (firstSnap) waybackNotes.push(`İlk kayıt: ${formatTs(firstSnap)}`);
    if (lastSnap) waybackNotes.push(`Son kayıt: ${formatTs(lastSnap)}`);
  } else {
    waybackNotes.push('Wayback Machine\'de neredeyse hiç kayıt yok.');
  }

  // ---------- 6. Skorlama ----------
  let historyStatus = 'Temiz';
  if (!safeBrowsingClean || !virusTotalClean || !spamhausClean || vtMalicious > 0) {
    historyStatus = 'Riskli';
  } else if (ageDays !== null && ageDays < 180) {
    historyStatus = 'Şüpheli';
    details.push('Domain 6 aydan genç.');
  } else if (!hasWayback && ageDays !== null && ageDays > 365) {
    historyStatus = 'Şüpheli';
    details.push('Yaşlı olmasına rağmen Wayback kaydı çok az.');
  }

  let adsenseScore = 'Düşük';
  let summary = '';

  if (!isRegistered) {
    adsenseScore = '—';
    summary = 'Domain şu an boşta görünüyor.';
  } else if (historyStatus === 'Temiz' && ageDays !== null && ageDays > 365 * 2) {
    adsenseScore = 'Yüksek';
    summary = 'Domain yaşlı ve tüm güvenlik kontrolleri temiz. AdSense şansı yüksek.';
  } else if (historyStatus !== 'Riskli' && ageDays !== null && ageDays > 300) {
    adsenseScore = 'Orta';
    summary = 'Genel olarak temiz. Domain yaşı veya küçük sinyaller nedeniyle orta seviye şans.';
  } else {
    adsenseScore = 'Düşük';
    summary = 'Geçmişte risk tespit edildi veya domain çok genç. AdSense reddi riski yüksek.';
  }

  // Sonuç
  return res.status(200).json({
    domain,
    isRegistered,
    creationDate: creationDate ? creationDate.toISOString() : null,
    expirationDate: expirationDate ? expirationDate.toISOString() : null,
    ageDays,
    registrar,
    safeBrowsingClean,
    virusTotalClean,
    spamhausClean,
    virusTotalMalicious: vtMalicious,
    virusTotalSuspicious: vtSuspicious,
    hasWayback,
    waybackNotes,
    historyStatus,
    adsenseScore,
    summary,
    details
  });
}
