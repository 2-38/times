/**
 * Trusted-Types-safe DOM helpers.
 *
 * Zero `innerHTML`, zero `outerHTML`, zero `insertAdjacentHTML`, zero inline
 * event handlers. URL linkification strictly allows only `https:` and `http:`
 * URLs and constructs text/anchor nodes directly via the DOM API.
 */

const URL_REGEX = /https?:\/\/[^\s<>"'`\u3000\uff09\u300d\u300f\u3011]+/g;

export function clearElement(el: Element): void {
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

export function renderLinkedText(container: HTMLElement, text: string): void {
  clearElement(container);
  let lastIndex = 0;
  URL_REGEX.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = URL_REGEX.exec(text)) !== null) {
    const rawUrl = match[0];
    const start = match.index;
    if (start > lastIndex) {
      container.appendChild(document.createTextNode(text.slice(lastIndex, start)));
    }

    // Trim trailing sentence punctuation that is rarely part of a URL
    let cleanUrl = rawUrl;
    let trailing = "";
    while (cleanUrl.length > 0 && /[.,;:!?)]$/.test(cleanUrl)) {
      trailing = cleanUrl.slice(-1) + trailing;
      cleanUrl = cleanUrl.slice(0, -1);
    }

    let safeHref: string | null = null;
    try {
      const parsed = new URL(cleanUrl);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        safeHref = parsed.href;
      }
    } catch {
      safeHref = null;
    }

    if (safeHref) {
      const a = document.createElement("a");
      a.href = safeHref;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = cleanUrl;
      container.appendChild(a);
    } else {
      container.appendChild(document.createTextNode(cleanUrl));
    }

    if (trailing) {
      container.appendChild(document.createTextNode(trailing));
    }
    lastIndex = start + rawUrl.length;
  }

  if (lastIndex < text.length) {
    container.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
}

export function formatTimestamp(ms: number): string {
  const date = new Date(ms);
  const now = new Date();
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    return `${hh}:${mm}`;
  }
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  if (date.getFullYear() === now.getFullYear()) {
    return `${month}/${day} ${hh}:${mm}`;
  }
  return `${date.getFullYear()}/${month}/${day} ${hh}:${mm}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}
