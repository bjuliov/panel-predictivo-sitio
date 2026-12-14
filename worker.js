// Panel predictivo del Observatorio 1405 · espacio de trabajo con datos ficticios.
// Sirve la maqueta del panel de riesgo (con el geoagente) y la página del proyecto.
// El ingreso lo resuelve acceso_1405.js, igual que en el portal, el monitor y la biblioteca.
//
// Variables y secretos (Cloudflare > Workers > panel-predictivo-sitio > Settings > Variables and Secrets):
//   USUARIO, CLAVE       secretos del ingreso (los mismos del monitor). Obligatorios.
//   AUTH_MODO, ACCESS_*  opcionales, ver acceso_1405.js.
//   ANTHROPIC_API_KEY    opcional. Si existe, el geoagente interpreta los pedidos con Claude;
//                        si no, usa sus reglas locales (la página funciona igual).
//   IA_MODELO            opcional. Modelo de Claude (por defecto claude-haiku-5-5).
//
// Regla: al modelo de lenguaje solo viajan el pedido escrito y cifras agregadas y ficticias de la maqueta.
import { quienEs, rutasDeIngreso, sinIngreso, privado } from "./acceso_1405.js";

const MODELO = "claude-haiku-5-5";
const MAX_PEDIDO = 12000;      // caracteres por llamada
const SISTEMA =
  "Trabajas dentro de la maqueta del panel de riesgo del Observatorio de Seguridad de Lo Barnechea. " +
  "Todas las cifras son ficticias. Analizas lugares y hechos, nunca personas. Responde en español de Chile.";

const respJSON = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });

// Extrae el primer objeto JSON de un texto (el modelo a veces lo envuelve en ```json).
function leerJSON(texto) {
  const a = texto.indexOf("{"), b = texto.lastIndexOf("}");
  if (a < 0 || b <= a) throw new Error("sin JSON");
  return JSON.parse(texto.slice(a, b + 1));
}

async function preguntarIA(request, env) {
  let cuerpo;
  try { cuerpo = await request.json(); } catch (e) { return respJSON({ error: "pedido mal formado" }, 400); }
  const pedido = String(cuerpo.prompt || "").slice(0, MAX_PEDIDO);
  if (!pedido) return respJSON({ error: "pedido vacío" }, 400);
  const comoJSON = !!cuerpo.json;
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({
      model: env.IA_MODELO || MODELO,
      max_tokens: 1024,
      system: SISTEMA + (comoJSON ? " Responde solo con un objeto JSON válido, sin texto antes ni después." : ""),
      messages: [{ role: "user", content: pedido }],
    }),
  });
  if (!r.ok) return respJSON({ error: "el modelo no respondió", estado: r.status }, 502);
  const d = await r.json();
  const texto = (d.content || []).filter((c) => c.type === "text").map((c) => c.text).join("").trim();
  if (!comoJSON) return respJSON({ text: texto });
  try { return respJSON({ data: leerJSON(texto) }); } catch (e) { return respJSON({ error: "respuesta sin JSON" }, 502); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const ingreso = await rutasDeIngreso(request, env, { inicio: "/", assets: env.ASSETS });
    if (ingreso) return ingreso;

    const yo = await quienEs(request, env);
    if (!yo) return sinIngreso(request, env);

    if (url.pathname === "/api/ia/estado") return respJSON({ ok: !!env.ANTHROPIC_API_KEY, modelo: env.IA_MODELO || MODELO });
    if (url.pathname === "/api/ia") {
      if (request.method !== "POST") return respJSON({ error: "usar POST" }, 405);
      if (!env.ANTHROPIC_API_KEY) return respJSON({ error: "IA no configurada" }, 503);
      return preguntarIA(request, env);
    }

    return privado(await env.ASSETS.fetch(request));
  },
};
