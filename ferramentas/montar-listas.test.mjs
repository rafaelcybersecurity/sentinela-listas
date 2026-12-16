// node --test ferramentas/*.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { assinaturasDoBazaar, dominiosDoUrlhaus, lerCsv, montar } from "./montar-listas.mjs";

const EX = new URL("./exemplos/", import.meta.url);
const ler = (n) => readFileSync(new URL(n, EX), "utf8");

test("CSV com aspas e cabeçalho em comentário", () => {
  const { cabecalho, linhas } = lerCsv('# "a","b","c","d"\n"1","x, y","3","4"\n');
  assert.deepEqual(cabecalho, ["a", "b", "c", "d"]);
  assert.equal(linhas[0][1], "x, y");
});

test("URLhaus: pega domínios, ignora IPs e sites de uso geral", () => {
  const d = dominiosDoUrlhaus(ler("urlhaus.csv"));
  assert.ok(d.has("baixar-atualizacao.exemplo-golpe.test"));
  assert.ok(!d.has("github.com") && !d.has("raw.githubusercontent.com"));
  assert.ok(![...d].some((h) => /^\d/.test(h)));
});

test("MalwareBazaar: só APK, com o nome da família", () => {
  const a = assinaturasDoBazaar(ler("bazaar.csv"));
  assert.equal(a.size, 2);
  assert.equal(a.get("a".repeat(64)), "FamiliaDeTeste (vírus de Android)");
  assert.equal(a.get("c".repeat(64)), "Vírus de Android");
});

test("monta os três arquivos e acumula assinaturas", async () => {
  const saida = mkdtempSync(join(tmpdir(), "listas-"));
  process.env.ARQUIVO_URLHAUS = fileURLToPath(new URL("urlhaus.csv", EX));
  process.env.ARQUIVO_BAZAAR = fileURLToPath(new URL("bazaar.csv", EX));
  const r = await montar(saida);
  assert.equal(r.virus, 2);
  const m = readFileSync(join(saida, "manifesto.txt"), "utf8");
  assert.match(m, /^versao \d{4}-\d{2}-\d{2}T/);
  assert.match(m, /golpes\.txt [0-9a-f]{64} \d+/);
  const r2 = await montar(saida); // rodar de novo não perde nem duplica
  assert.equal(r2.virus, 2);
});
