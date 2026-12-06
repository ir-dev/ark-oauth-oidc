import { createServer } from 'node:http';

/**
 * The smallest thing that behaves like Express: a middleware chain over node:http, so the tests
 * exercise the middleware exactly as a real application mounts it — without depending on Express.
 */
export function app(...middlewares) {
  const server = createServer((req, res) => {
    let i = 0;
    const next = (error) => {
      if (error) {
        res.statusCode = 500;
        return res.end(`error: ${error.message}`);
      }
      const handler = middlewares[i++];
      if (!handler) {
        res.statusCode = 404;
        return res.end('not found');
      }
      Promise.resolve(handler(req, res, next)).catch(next);
    };
    next();
  });
  return server;
}

export function route(path, ...handlers) {
  return (req, res, next) => {
    if (new URL(req.url, 'http://x').pathname !== path) return next();
    let i = 0;
    const step = () => {
      const handler = handlers[i++];
      return handler ? handler(req, res, step) : undefined;
    };
    return step();
  };
}

/** A browser: keeps cookies, follows redirects, and reports where it ended up. */
export class Browser {
  constructor() {
    this.cookies = new Map();
  }

  cookieHeader() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  /** Submits a form the way a browser does: a same-origin POST, then redirects followed as GETs. */
  post(url, form, options = {}) {
    return this.go(url, { ...options, method: 'POST', form });
  }

  /**
   * Follows a page that posts a form by itself, as the provider's form_post page and this
   * library's relay page do, for as long as the answer is another such page. The first POST is
   * what a browser makes of a form on somebody else's site: no SameSite=Lax cookie goes with it.
   * Every later one comes from the application's own page, so the cookies ride along.
   */
  async submitForms(page, { maxHops = 5 } = {}) {
    let current = page;
    let crossSite = true;
    for (let hop = 0; hop < maxHops; hop += 1) {
      const form = formOf(current.body);
      // Only a form that carries a sign-in answer: the access-denied page has forms of its own.
      if (!form || !('code' in form.fields || 'error' in form.fields)) return current;
      const target = new URL(form.action, current.url).toString();
      current = await this.go(target, {
        method: 'POST',
        form: form.fields,
        cookies: !crossSite,
        headers: { 'sec-fetch-site': crossSite ? 'cross-site' : 'same-origin' }
      });
      crossSite = false;
    }
    throw new Error('the page kept posting a form');
  }

  async go(url, { method = 'GET', maxRedirects = 10, headers = {}, follow = true, form = null, cookies = true } = {}) {
    let current = url;
    let body = form ? new URLSearchParams(form) : undefined;
    const trail = [];
    for (let i = 0; i <= maxRedirects; i += 1) {
      const response = await fetch(current, {
        method,
        body,
        redirect: 'manual',
        headers: {
          ...(body ? { 'sec-fetch-site': 'same-origin' } : {}),
          ...headers,
          ...(cookies && this.cookies.size ? { cookie: this.cookieHeader() } : {})
        }
      });
      body = undefined;
      // Withheld from the cross-site request only: the redirects that follow it are navigations.
      cookies = true;

      for (const raw of response.headers.getSetCookie?.() ?? []) {
        const [pair] = raw.split(';');
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (value === '' || /max-age=0/i.test(raw)) this.cookies.delete(name);
        else this.cookies.set(name, value);
      }

      trail.push({ url: current, status: response.status });
      const location = response.headers.get('location');
      if (!follow) return { response, location, body: await response.text(), url: current, trail };
      if (response.status >= 300 && response.status < 400 && location) {
        current = new URL(location, current).toString();
        method = 'GET';
        continue;
      }
      return { response, body: await response.text(), url: current, trail };
    }
    throw new Error('too many redirects');
  }
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"' };
const unescapeHtml = (value) =>
  value.replace(/&(?:#(\d+)|#x([0-9a-f]+)|(amp|lt|gt|quot));/gi, (_, dec, hex, name) =>
    name ? ENTITIES[name.toLowerCase()] : String.fromCodePoint(dec ? Number(dec) : parseInt(hex, 16))
  );

/** The first form of a page: where it posts and its hidden fields. Null when the page has none. */
export function formOf(html) {
  const form = /<form\b[^>]*\bmethod="post"[^>]*\baction="([^"]*)"[^>]*>([\s\S]*?)<\/form>/i.exec(html ?? '');
  if (!form) return null;
  const fields = {};
  for (const input of form[2].matchAll(/<input\b[^>]*\btype="hidden"[^>]*\bname="([^"]*)"[^>]*\bvalue="([^"]*)"[^>]*>/gi)) {
    fields[unescapeHtml(input[1])] = unescapeHtml(input[2]);
  }
  return { action: unescapeHtml(form[1]), fields };
}

export async function serve(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}
