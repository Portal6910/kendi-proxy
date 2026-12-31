// Kisisel, sifreli proxy. Gidilen adresler kaydedilmez. Sifre: PROXY_SIFRE ortam degiskeni.
const http = require("http");
const net = require("net");
const dns = require("dns");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");

const SIFRE = process.env.PROXY_SIFRE || "";
if (SIFRE.length < 20) { console.error("PROXY_SIFRE yok veya 20 karakterden kisa"); process.exit(1); }
const AYLIK_SINIR = 5e9; // Render hakki ayda 5 GB
const EN_FAZLA = 100;
const ozet = s => crypto.createHash("sha256").update(String(s)).digest();
const DOGRU = ozet(SIFRE);

// Server'in kendi ic agina erisimi engelle
const yasak = new net.BlockList();
for (const [a, b] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4]]) yasak.addSubnet(a, b);

// Aylik sayac. Server uyuyunca hafiza silinir; uygulama bildigi son toplami geri verir.
let ay = "", bayt = 0, kimlik = "";
const ayKontrol = () => {
  const b = new Date().toISOString().slice(0, 7);
  if (b !== ay) { ay = b; bayt = 0; kimlik = crypto.randomBytes(6).toString("hex"); }
};
const sinirda = n => {
  ayKontrol();
  if (n) bayt += n + Math.ceil(n / 33); // ~%3 sifreleme payi
  return bayt > AYLIK_SINIR;
};
const kota = m => {
  ayKontrol();
  // Baska bir acilistan kalan toplam bizden buyukse onu al
  if (m.ay === ay && m.kimlik !== kimlik && Number.isSafeInteger(m.bayt) && m.bayt > bayt)
    bayt = Math.min(m.bayt, AYLIK_SINIR);
  return JSON.stringify({ ay, bayt, kimlik, simdi: Date.now() });
};

const web = http.createServer((q, r) => { r.writeHead(200, { "Content-Type": "text/plain" }); r.end("ok"); });
const wss = new WebSocketServer({ server: web, maxPayload: 1024 * 1024, perMessageDeflate: false });

wss.on("connection", ws => {
  let hedef = null, basladi = false;
  const kapat = () => { if (hedef) hedef.destroy(); ws.close(); };
  const sure = setTimeout(() => ws.terminate(), 10000);
  ws.on("error", () => {});
  ws.on("close", () => { clearTimeout(sure); if (hedef) hedef.destroy(); });
  ws.on("message", (veri, ikili) => {
    if (basladi) {
      if (!hedef || !ikili || sinirda(veri.length)) return kapat();
      if (!hedef.write(veri)) { ws.pause(); hedef.once("drain", () => ws.resume()); }
      return;
    }
    basladi = true;
    clearTimeout(sure);
    let m;
    try { m = JSON.parse(veri.toString()); } catch { return kapat(); }
    if (!m || !crypto.timingSafeEqual(ozet(m.sifre), DOGRU)) return ws.close(4001, "sifre");
    if (m.deneme === true) { ws.send(m.kota === true ? kota(m) : "ok"); return ws.close(1000); }
    if (typeof m.adres !== "string" || m.adres.length > 253 || wss.clients.size > EN_FAZLA || sinirda(0)) return ws.close(4002, "sinir");
    dns.lookup(m.adres, { family: 4 }, (hata, ip) => {
      if (ws.readyState !== 1) return;
      if (hata || yasak.check(ip)) return ws.close(4003, "adres");
      hedef = net.connect(443, ip); // sadece HTTPS
      hedef.setTimeout(300000, kapat);
      hedef.on("connect", () => ws.send("ok"));
      hedef.on("data", d => {
        if (sinirda(d.length)) return kapat();
        hedef.pause();
        ws.send(d, () => hedef.resume());
      });
      hedef.on("error", kapat);
      hedef.on("close", () => ws.close());
    });
  });
});
web.listen(process.env.PORT || 3000, "0.0.0.0", () => console.log("Hazir"));
