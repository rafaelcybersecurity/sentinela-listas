// Monta as listas que o app baixa: golpes.txt (sites), assinaturas.txt (vírus de Android) e manifesto.txt.
//
// Uso:      ABUSECH_AUTH_KEY=<sua chave> node ferramentas/montar-listas.mjs [pasta-de-saida]
// Teste:    ARQUIVO_URLHAUS=a.csv ARQUIVO_BAZAAR=b.csv node ferramentas/montar-listas.mjs saida/
//
// Fontes: URLhaus (sites que espalham vírus) e MalwareBazaar (amostras de vírus), ambas da abuse.ch.
// A chave NUNCA vai para o app nem para o git: só existe aqui, numa variável de ambiente ou num segredo do GitHub.
// Mais as listas manuais em ferramentas/manuais/ (golpes brasileiros que a gente mesmo cadastra).

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const AQUI = dirname(fileURLToPath(import.meta.url));

/** Sites de uso geral onde criminosos hospedam arquivos. Bloquear o site inteiro quebraria o celular do cliente. */
export const NAO_BLOQUEAR = [
  "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com", "googleusercontent.com",
  "googleapis.com", "gstatic.com", "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com",
  "discordapp.net", "onedrive.live.com", "live.com", "1drv.ms", "sharepoint.com", "mediafire.com",
  "amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net", "telegram.org", "t.me", "archive.org",
  "sourceforge.net", "pastebin.com", "bit.ly", "cutt.ly", "tinyurl.com", "whatsapp.com", "whatsapp.net",
  "facebook.com", "instagram.com", "microsoft.com", "apple.com", "cloudflare.com", "workers.dev", "pages.dev",
  "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "gofile.io", "anonfiles.com",
];
const LIMITE_ASSINATURAS = 300_000;

/** Lê CSV (com aspas) e devolve { cabecalho, linhas }. O cabeçalho da abuse.ch vem num comentário "# ...". */
export function lerCsv(texto) {
  let cabecalho = null;
  const linhas = [];
  for (const bruta of texto.split(/\r?\n/)) {
    if (!bruta.trim()) continue;
    if (bruta.startsWith("#")) {
      const c = campos(bruta.slice(1));
      if (c.length > 3) cabecalho = c.map((x) => x.trim().toLowerCase());
      continue;
    }
    linhas.push(campos(bruta));
  }
  return { cabecalho, linhas };
}

function campos(linha) {
  const saida = [];
  let atual = "", aspas = false;
  for (let i = 0; i < linha.length; i++) {
    const c = linha[i];
    if (aspas) {
      if (c === '"' && linha[i + 1] === '"') { atual += '"'; i++; }
      else if (c === '"') aspas = false;
      else atual += c;
    } else if (c === '"') aspas = true;
    else if (c === ",") { saida.push(atual.trim()); atual = ""; }
    else atual += c;
  }
  saida.push(atual.trim());
  return saida;
}

const coluna = (cab, nomes, padrao) => {
  if (cab) for (const n of nomes) { const i = cab.indexOf(n); if (i >= 0) return i; }
  return padrao;
};

/** Domínios dos sites do URLhaus, sem IPs e sem os sites de uso geral. */
export function dominiosDoUrlhaus(texto) {
  const { cabecalho, linhas } = lerCsv(texto);
  const iUrl = coluna(cabecalho, ["url"], 2);
  const saida = new Set();
  for (const l of linhas) {
    let host;
    try { host = new URL(l[iUrl]).hostname.toLowerCase().replace(/\.$/, ""); } catch { continue; }
    if (!host || /^[\d.]+$/.test(host) || host.startsWith("[") || !host.includes(".")) continue;
    if (NAO_BLOQUEAR.some((d) => host === d || host.endsWith("." + d))) continue;
    saida.add(host);
  }
  return saida;
}

/** Vírus de Android do MalwareBazaar: sha256 -> nome da família. */
export function assinaturasDoBazaar(texto) {
  const { cabecalho, linhas } = lerCsv(texto);
  const iHash = coluna(cabecalho, ["sha256_hash", "sha256"], 1);
  const iTipo = coluna(cabecalho, ["file_type_guess", "file_type"], 6);
  const iNome = coluna(cabecalho, ["signature"], 8);
  const saida = new Map();
  for (const l of linhas) {
    const hash = (l[iHash] || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash) || (l[iTipo] || "").toLowerCase() !== "apk") continue;
    const nome = (l[iNome] || "").trim();
    saida.set(hash, !nome || nome.toLowerCase() === "n/a" ? "Vírus de Android" : `${nome} (vírus de Android)`);
  }
  return saida;
}

const linhasDe = (arquivo) =>
  existsSync(arquivo) ? readFileSync(arquivo, "utf8").split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter(Boolean) : [];

async function baixar(url) {
  const r = await fetch(url, { headers: { "User-Agent": "Sentinela-montador" } });
  if (!r.ok) {
    // Mostra o começo da resposta (sem a chave), para saber se é a abuse.ch ou um bloqueio no caminho.
    const corpo = (await r.text()).replace(/\s+/g, " ").slice(0, 300);
    throw new Error(`HTTP ${r.status} em ${url.replace(/exports\/[^/]+/, "exports/<chave>")}: ${corpo}`);
  }
  const bytes = Buffer.from(await r.arrayBuffer());
  // a abuse.ch pode mandar .zip em algumas exportações; aqui usamos as que vêm em texto
  return bytes.toString("utf8");
}

async function fonte(variavelArquivo, url) {
  if (process.env[variavelArquivo]) return readFileSync(process.env[variavelArquivo], "utf8");
  // trim: um espaço ou quebra de linha colados junto com a chave dão "403" na abuse.ch
  const chave = (process.env.ABUSECH_AUTH_KEY || "").trim();
  if (!chave) throw new Error(`Falta ABUSECH_AUTH_KEY (ou ${variavelArquivo} para testar com arquivo local).`);
  return baixar(url.replace("<chave>", encodeURIComponent(chave)));
}

export async function montar(saida) {
  mkdirSync(saida, { recursive: true });
  const urlhaus = await fonte("ARQUIVO_URLHAUS", "https://urlhaus-api.abuse.ch/v2/files/exports/<chave>/recent.csv");
  const bazaar = await fonte("ARQUIVO_BAZAAR", "https://mb-api.abuse.ch/v2/files/exports/<chave>/recent.csv");

  const dominios = dominiosDoUrlhaus(urlhaus);
  for (const d of linhasDe(join(AQUI, "manuais", "golpes-br.txt"))) dominios.add(d.toLowerCase());

  // As assinaturas se acumulam: um vírus antigo continua sendo vírus.
  const assinaturas = new Map();
  for (const l of linhasDe(join(saida, "assinaturas.txt"))) {
    const i = l.indexOf(" ");
    if (i === 64) assinaturas.set(l.slice(0, 64), l.slice(65));
  }
  for (const [h, n] of assinaturasDoBazaar(bazaar)) assinaturas.set(h, n);
  for (const l of linhasDe(join(AQUI, "manuais", "assinaturas-br.txt"))) {
    const i = l.indexOf(" ");
    if (i === 64) assinaturas.set(l.slice(0, 64).toLowerCase(), l.slice(65));
  }
  const ultimas = [...assinaturas].slice(-LIMITE_ASSINATURAS);

  const textoGolpes = [...dominios].sort().join("\n") + "\n";
  const textoAssinaturas = ultimas.map(([h, n]) => `${h} ${n}`).join("\n") + "\n";
  writeFileSync(join(saida, "golpes.txt"), textoGolpes);
  writeFileSync(join(saida, "assinaturas.txt"), textoAssinaturas);
  const sha = (t) => createHash("sha256").update(Buffer.from(t, "utf8")).digest("hex");
  const manifesto = [
    `versao ${new Date().toISOString().replace(/\.\d+Z$/, "Z")}`,
    `golpes.txt ${sha(textoGolpes)} ${dominios.size}`,
    `assinaturas.txt ${sha(textoAssinaturas)} ${ultimas.length}`,
  ].join("\n") + "\n";
  writeFileSync(join(saida, "manifesto.txt"), manifesto); // por último: o app só vê a versão nova quando tudo já foi gravado
  return { sites: dominios.size, virus: ultimas.length };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const saida = process.argv[2] || join(AQUI, "..", "publicar");
  montar(saida)
    .then((r) => console.log(`Listas prontas em ${saida}: ${r.sites} sites de golpe, ${r.virus} vírus de Android.`))
    .catch((e) => { console.error("Erro:", e.message); process.exit(1); });
}
