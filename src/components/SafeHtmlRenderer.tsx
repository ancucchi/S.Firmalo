import React from 'react';

interface SafeHtmlRendererProps {
  html: string;
  className?: string;
}

const ALLOWED_TAGS = new Set([
  'p',
  'br',
  'b',
  'strong',
  'i',
  'em',
  'u',
  's',
  'code',
  'span',
  'div',
  'ul',
  'ol',
  'li',
  'a',
]);

function isSafeHref(href: string | null): string | null {
  if (!href) return null;
  const trimmed = href.trim();
  if (/^(https?:|mailto:)/i.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function renderNode(node: ChildNode, key: string): React.ReactNode {
  if (node.nodeType === Node.TEXT_NODE) {
    return node.textContent;
  }
  if (node.nodeType !== Node.ELEMENT_NODE) {
    return null;
  }

  const el = node as Element;
  const tag = el.tagName.toLowerCase();

  // Drop dangerous container elements completely
  if (tag === 'script' || tag === 'style' || tag === 'iframe' || tag === 'object' || tag === 'embed') {
    return null;
  }

  const children = Array.from(el.childNodes).map((child, idx) =>
    renderNode(child, `${key}-${idx}`)
  );

  if (!ALLOWED_TAGS.has(tag)) {
    return <React.Fragment key={key}>{children}</React.Fragment>;
  }

  if (tag === 'br') {
    return <br key={key} />;
  }

  if (tag === 'a') {
    const safeHref = isSafeHref(el.getAttribute('href'));
    if (!safeHref) {
      return <span key={key}>{children}</span>;
    }
    return (
      <a
        key={key}
        href={safeHref}
        target="_blank"
        rel="noopener noreferrer"
        className="underline text-[#14532D] hover:text-[#0f3f22]"
      >
        {children}
      </a>
    );
  }

  if (tag === 'code') {
    return (
      <code key={key} className="font-mono text-[13px] bg-neutral-100 px-1 py-0.5 rounded-none">
        {children}
      </code>
    );
  }

  if (tag === 'ul') {
    return (
      <ul key={key} className="list-disc pl-5 space-y-1 text-left">
        {children}
      </ul>
    );
  }

  if (tag === 'ol') {
    return (
      <ol key={key} className="list-decimal pl-5 space-y-1 text-left">
        {children}
      </ol>
    );
  }

  const TagName = tag as keyof React.JSX.IntrinsicElements;
  return <TagName key={key}>{children}</TagName>;
}

export const SafeHtmlRenderer: React.FC<SafeHtmlRendererProps> = ({ html, className }) => {
  if (typeof DOMParser === 'undefined') {
    const stripped = html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    return <div className={className}>{stripped}</div>;
  }

  const doc = new DOMParser().parseFromString(html, 'text/html');
  const nodes = Array.from(doc.body.childNodes).map((child, idx) =>
    renderNode(child, `desc-${idx}`)
  );

  return <div className={className}>{nodes}</div>;
};
