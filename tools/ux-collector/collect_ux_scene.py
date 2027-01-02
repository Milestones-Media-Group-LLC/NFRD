#!/usr/bin/env python3
"""External Playwright reference collector emitting bounded UxSceneBundle v1 JSON."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json, os, shutil, sys
from pathlib import Path
from typing import Any

try:
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:
    sync_playwright = None  # type: ignore[assignment]

SCENE_VERSION, MAX_VIEWPORTS, MAX_NODES_PER_VIEWPORT, MAX_ID_LEN, MAX_BUNDLE_BYTES = 1, 4, 256, 64, 64_000
VIEWPORT_SPECS = {"phone": (390, 844), "tablet": (768, 1024), "desktop": (1440, 900), "ultrawide": (1920, 1080)}
PLAYWRIGHT_MISSING_ERR = "playwright is not installed; run: pip install playwright && playwright install chromium"
CHROMIUM_ENV_KEYS = ("NFRD_CHROMIUM_PATH", "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH")
SYSTEM_BROWSER_CMDS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "msedge")
MACOS_BROWSER_PATHS = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")

CAPTURE_DOM_JS = r"""(viewportOnly) => {
  const vw = window.innerWidth, vh = window.innerHeight, vpArea = Math.max(1, vw * vh), docNoHScroll = document.documentElement.scrollWidth <= vw + 1;
  const IGNORE = new Set(['html','head','meta','link','script','style','noscript','template','title','base','br','hr','wbr','source','track','colgroup','col','defs','clippath','mask','pattern','symbol','lineargradient','radialgradient','stop','path','circle','rect','line','polyline','polygon','g','use','text','tspan']);
  const PRES = new Set(['span','strong','em','b','i','small','code','abbr','mark','sub','sup','u','s','time','svg']), TEXT_ROLES = new Set(['heading','text','label','button','link','input','badge']);
  const CONTAINERS = new Set(['header','main','section','article','aside','footer','form','fieldset','dialog','figure','details','ul','ol','dl','table','tr']);
  const _cv = document.createElement('canvas'); _cv.width = 1; _cv.height = 1;
  const _cx = _cv.getContext('2d', { willReadFrequently: true });
  const parseRgba = (s) => {
    if (!s || s === 'transparent' || s === 'none') return null;
    const m = s.match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,/\s]+([\d.%]+))?\s*\)/i);
    if (m) {
      const a = m[4] === undefined ? 1 : (m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]));
      return { r: +m[1], g: +m[2], b: +m[3], a: Math.max(0, Math.min(1, Number.isFinite(a) ? a : 1)) };
    }
    if (!_cx) return null;
    _cx.clearRect(0, 0, 1, 1); _cx.fillStyle = 'rgba(0,0,0,0)'; _cx.fillStyle = s; _cx.fillRect(0, 0, 1, 1);
    const d = _cx.getImageData(0, 0, 1, 1).data;
    return d[3] === 0 ? null : { r: d[0], g: d[1], b: d[2], a: d[3] / 255 };
  };
  const toHex = (r, g, b) => '#' + [r, g, b].map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');
  const fmtCol = (c) => (!c || c.a <= 0.01) ? null : (c.a >= 0.99 ? toHex(c.r, c.g, c.b) : `rgba(${Math.round(c.r)},${Math.round(c.g)},${Math.round(c.b)},${+c.a.toFixed(2)})`);
  const ovArea = (a, b) => Math.max(0, Math.min(a.right, b.x + b.w) - Math.max(a.left, b.x)) * Math.max(0, Math.min(a.bottom, b.y + b.h) - Math.max(a.top, b.y));
  const boxOv = (a, b) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
  const isSrOnly = (el, r, cs) => {
    const cls = typeof el.className === 'string' ? el.className : '', clip0 = cs.clip && cs.clip.replace(/\s+/g, '') === 'rect(0px,0px,0px,0px)';
    const inset = cs.clipPath && (cs.clipPath.includes('inset(50%') || cs.clipPath.includes('inset(100%')), off = (cs.position === 'absolute' || cs.position === 'fixed') && (r.right <= 0 || r.bottom <= 0 || r.left <= -999 || r.top <= -999);
    return Boolean((r.width <= 1.5 && r.height <= 1.5) || clip0 || inset || off || (/\b(sr-only|visually-hidden|screen-reader-text)\b/i.test(cls) && (r.width <= 2 || r.height <= 2 || r.right <= 0)));
  };
  const getVisText = (root) => {
    const parts = [], walk = (n) => {
      if (parts.length >= 48) return;
      if (n.nodeType === 3) { const t = n.nodeValue.trim(); if (t) parts.push(t); return; }
      if (n.nodeType !== 1) return;
      const nt = n.tagName.toLowerCase();
      if (IGNORE.has(nt) || ['svg','input','select','textarea'].includes(nt) || n.getAttribute('aria-hidden') === 'true' || n.hasAttribute('inert')) return;
      const cs = getComputedStyle(n);
      if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0 || isSrOnly(n, n.getBoundingClientRect(), cs)) return;
      for (const ch of n.childNodes) walk(ch);
    };
    for (const ch of root.childNodes) walk(ch);
    return parts.join(' ').replace(/\s+/g, ' ').trim();
  };
  const cardLinks = new Set();
  for (const a of document.querySelectorAll('a,[role="link"]')) {
    const r = a.getBoundingClientRect(), cs = getComputedStyle(a), bg = parseRgba(cs.backgroundColor), clearBg = (!bg || bg.a <= 0.05) && cs.backgroundImage === 'none';
    const directTxt = [...a.childNodes].some((n) => n.nodeType === 3 && n.nodeValue.trim().length > 0);
    const absOv = clearBg && (cs.position === 'absolute' || cs.position === 'fixed') && !getVisText(a) && a.parentElement && [...a.parentElement.querySelectorAll('h1,h2,h3,h4,h5,h6,p,img,article')].some((s) => s !== a && !a.contains(s) && ovArea(s.getBoundingClientRect(), { x: r.left, y: r.top, w: r.width, h: r.height }) > 1);
    if (r.width * r.height > 0.25 * vpArea || absOv || (clearBg && !directTxt && a.querySelector('h1,h2,h3,h4,h5,h6,article,p'))) cardLinks.add(a);
  }
  const skipNested = (el, tag) => {
    for (let p = el.parentElement; p; p = p.parentElement) {
      const pt = p.tagName.toLowerCase(), pr = (p.getAttribute('role') || '').toLowerCase();
      if (['button','summary','select','textarea'].includes(pt) || ['button','switch','tab','menuitem'].includes(pr)) return true;
      if (((pt === 'a' || pr === 'link') && (!cardLinks.has(p) || PRES.has(tag))) || (pt === 'label' && (PRES.has(tag) || tag === 'img'))) return true;
      if (['p','h1','h2','h3','h4','h5','h6','figcaption','blockquote','pre','dt','dd'].includes(pt) && PRES.has(tag)) return true;
    }
    return false;
  };
  const classify = (el, tag, r) => {
    const ar = (el.getAttribute('role') || '').toLowerCase();
    if (ar === 'heading') return { role: 'heading', level: Math.max(1, Math.min(6, parseInt(el.getAttribute('aria-level') || '2', 10) || 2)) };
    if (['button','switch','tab','menuitem'].includes(ar) || tag === 'button' || tag === 'summary') return { role: 'button' };
    if (ar === 'link') return { role: 'link' };
    if (['textbox','searchbox','combobox','checkbox','radio','slider','spinbutton'].includes(ar) || tag === 'select' || tag === 'textarea') return { role: 'input' };
    if (ar === 'navigation' || tag === 'nav') return { role: 'nav' };
    if (ar === 'img' || ['img','video','canvas'].includes(tag) || (tag === 'svg' && el.getAttribute('aria-label') && r.width >= 16 && r.height >= 16)) return { role: 'media' };
    if (/^h[1-6]$/.test(tag)) return { role: 'heading', level: +tag[1] };
    if (tag === 'a') return (el.hasAttribute('href') || el.hasAttribute('onclick') || el.tabIndex >= 0) ? { role: 'link' } : null;
    if (tag === 'input') { const tp = (el.getAttribute('type') || 'text').toLowerCase(); return tp === 'hidden' ? null : (['submit','button','reset'].includes(tp) ? { role: 'button' } : { role: 'input' }); }
    if (tag === 'label' || tag === 'dt') return { role: 'label' };
    if (['p','blockquote','pre','figcaption','dd'].includes(tag)) return { role: 'text' };
    if (['li','td','th'].includes(tag)) return el.querySelector('p,h1,h2,h3,h4,h5,h6,a,button,ul,ol,div') ? { role: 'container' } : { role: 'text' };
    if (CONTAINERS.has(tag)) return { role: 'container' };
    if ((tag === 'div' || tag === 'span') && el.hasAttribute('onclick')) return { role: 'container', clickable_div: true };
    return tag === 'div' ? { role: 'container', plainDiv: true } : null;
  };
  const labelRect = (el, fb) => {
    if (!el.querySelector('input,select,textarea')) return fb;
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const ch of el.childNodes) {
      if (ch.nodeType === 1 && ch.matches('input,select,textarea')) continue;
      const rng = document.createRange(); rng.selectNode(ch); const rr = rng.getBoundingClientRect();
      if (rr.width > 0 && rr.height > 0) { x0 = Math.min(x0, rr.left); y0 = Math.min(y0, rr.top); x1 = Math.max(x1, rr.right); y1 = Math.max(y1, rr.bottom); }
    }
    return x1 > x0 && y1 > y0 ? { left: x0, top: y0, right: x1, bottom: y1, width: x1 - x0, height: y1 - y0 } : fb;
  };
  const clipBox = (el, raw, cs) => {
    let x0 = raw.left, y0 = raw.top, x1 = raw.right, y1 = raw.bottom, clipped = false, pos = cs.position, sx = false, sy = false;
    for (let a = el.parentElement; a && pos !== 'fixed'; a = a.parentElement) {
      const acs = getComputedStyle(a), root = a === document.body || a === document.documentElement;
      if (acs.display === 'none' || acs.visibility === 'hidden' || parseFloat(acs.opacity) === 0) return null;
      if (!root && (acs.overflowX === 'auto' || acs.overflowX === 'scroll') && a.scrollWidth > a.clientWidth + 1) sx = true;
      if (!root && (acs.overflowY === 'auto' || acs.overflowY === 'scroll') && a.scrollHeight > a.clientHeight + 1) sy = true;
      if (acs.overflowX === 'hidden' || acs.overflowX === 'clip') {
        const ar = a.getBoundingClientRect(), bl = root ? 0 : (parseFloat(acs.borderLeftWidth) || 0), br = root ? 0 : (parseFloat(acs.borderRightWidth) || 0);
        const cl = root ? 0 : ar.left + bl, cr = root ? vw : (a.clientWidth > 0 ? cl + a.clientWidth : ar.right - br);
        if (x0 < cl - 0.5 || x1 > cr + 0.5) clipped = true;
        x0 = Math.max(x0, cl); x1 = Math.min(x1, cr);
      }
      if (!root && (acs.overflowY === 'hidden' || acs.overflowY === 'clip')) {
        const ar = a.getBoundingClientRect(), bt = parseFloat(acs.borderTopWidth) || 0, bb = parseFloat(acs.borderBottomWidth) || 0;
        const ct = ar.top + bt, cb = a.clientHeight > 0 ? ct + a.clientHeight : ar.bottom - bb;
        if (y0 < ct - 0.5 || y1 > cb + 0.5) clipped = true;
        y0 = Math.max(y0, ct); y1 = Math.min(y1, cb);
      }
      pos = acs.position;
    }
    return (x1 - x0 <= 0.5 || y1 - y0 <= 0.5) ? null : { x: x0, y: y0, w: x1 - x0, h: y1 - y0, clipped: clipped && docNoHScroll, sx, sy };
  };
  const isTextHidden = (cs) => {
    const ti = Math.abs(parseFloat(cs.textIndent) || 0), fs = parseFloat(cs.fontSize) || 0, clipX = cs.overflowX === 'hidden' || cs.overflowX === 'clip';
    return Boolean(clipX && (ti >= 500 || fs <= 1));
  };
  const bgChain = (startEl, box) => {
    const cx = Math.max(0, Math.min(vw - 1, box.x + box.w * 0.5)), cy = Math.max(0, Math.min(vh - 1, box.y + box.h * 0.5));
    const pts = (box.x + box.w > 0 && box.x < vw && box.y + box.h > 0 && box.y < vh && document.elementsFromPoint) ? document.elementsFromPoint(cx, cy) : [];
    const idx = pts.indexOf(startEl);
    if (idx >= 0) return pts.slice(idx);
    const anc = []; for (let cur = startEl; cur && cur.nodeType === 1; cur = cur.parentElement) anc.push(cur);
    return anc;
  };
  const resolveBgInfo = (startEl, box) => {
    let r = 0, g = 0, b = 0, rem = 1;
    for (const cur of bgChain(startEl, box)) {
      if (!cur || cur.nodeType !== 1) continue;
      if (['VIDEO','CANVAS','IMG','PICTURE'].includes(cur.tagName) && cur !== startEl && !cur.contains(startEl)) return { bg: null, bg_kind: 'media' };
      const ccs = getComputedStyle(cur);
      if (ccs.backgroundImage && ccs.backgroundImage !== 'none') return { bg: null, bg_kind: /gradient\(/i.test(ccs.backgroundImage) ? 'gradient' : 'media' };
      if (ccs.backdropFilter && ccs.backdropFilter !== 'none') return { bg: null, bg_kind: 'media' };
      for (const ch of cur.children) { if (['VIDEO','CANVAS','IMG','PICTURE'].includes(ch.tagName) && ch !== startEl && !ch.contains(startEl) && ovArea(ch.getBoundingClientRect(), box) > 0.25 * box.w * box.h) return { bg: null, bg_kind: 'media' }; }
      const bg = parseRgba(ccs.backgroundColor), ea = bg ? bg.a * Math.max(0, Math.min(1, parseFloat(ccs.opacity) || 1)) : 0;
      if (ea > 0.001) {
        const w = rem * ea; r += bg.r * w; g += bg.g * w; b += bg.b * w; rem *= (1 - ea);
        if (rem <= 0.01) { const inv = 1 / (1 - rem); return { bg: toHex(r * inv, g * inv, b * inv), bg_kind: null }; }
      }
    }
    if (getComputedStyle(document.documentElement).colorScheme === 'dark') return { bg: null, bg_kind: rem > 0.05 ? 'translucent' : 'unknown' };
    return { bg: toHex(r + 255 * rem, g + 255 * rem, b + 255 * rem), bg_kind: null };
  };
  const effOpacity = (el) => { let o = 1; for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) { const v = parseFloat(getComputedStyle(cur).opacity); if (Number.isFinite(v)) o *= Math.max(0, Math.min(1, v)); } return o; };
  const isAnim = (el, eo) => { for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) { const s = getComputedStyle(cur), td = parseFloat(s.transitionDuration) || 0, ad = parseFloat(s.animationDuration) || 0; if ((s.animationName && s.animationName !== 'none' && ad > 0 && s.animationPlayState !== 'paused') || (eo < 0.99 && td > 0)) return true; } return false; };
  const cands = [], els = document.querySelectorAll('*');
  for (let idx = 0; idx < els.length; idx++) {
    const el = els[idx], tag = el.tagName.toLowerCase();
    if (IGNORE.has(tag) || el.closest('[aria-hidden="true"],[inert]')) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse' || parseFloat(cs.opacity) === 0) continue;
    let raw = el.getBoundingClientRect();
    if (raw.width <= 0 || raw.height <= 0 || isSrOnly(el, raw, cs) || skipNested(el, tag)) continue;
    const info = classify(el, tag, raw); if (!info) continue;
    if (info.role === 'label') raw = labelRect(el, raw);
    const textHidden = isTextHidden(cs), visText = textHidden ? '' : getVisText(el), noPtr = cs.pointerEvents === 'none';
    if ((['text','heading','label','badge'].includes(info.role) && !visText) || (noPtr && ['button','link'].includes(info.role) && !visText)) continue;
    const box = clipBox(el, raw, cs); if (!box || (viewportOnly && (box.y >= vh || box.y + box.h <= 0))) continue;
    const ownSx = (cs.overflowX === 'auto' || cs.overflowX === 'scroll') && el.scrollWidth > el.clientWidth + 1, ownSy = (cs.overflowY === 'auto' || cs.overflowY === 'scroll') && el.scrollHeight > el.clientHeight + 1;
    const inlineFlow = cs.display === 'inline', lineRects = inlineFlow ? [...el.getClientRects()].filter((q) => q.width > 0.5 && q.height > 0.5).map((q) => ({ x: q.left, y: q.top, w: q.width, h: q.height })) : [];
    const inlineProse = Boolean(inlineFlow && info.role === 'link' && !el.closest('nav,[role="navigation"]') && el.closest('p,blockquote,dd,figcaption'));
    cands.push({ idx, el, tag, cs, rawW: raw.width, rawH: raw.height, box, visText, textHidden, noPtr, ownSx, ownSy, inlineFlow, inlineProse, lineRects, ...info });
  }
  const candMap = new Map(cands.map((c) => [c.el, c])), branches = new Map(), keepSet = new Set();
  for (let i = cands.length - 1; i >= 0; i--) {
    const c = cands[i]; if (c.plainDiv && !c.ownSx && !c.ownSy && !c.clickable_div && (branches.get(c.el)?.size || 0) < 2) continue;
    keepSet.add(c.el); let child = c.el;
    for (let p = c.el.parentElement; p; p = p.parentElement) { if (candMap.has(p)) { if (!branches.has(p)) branches.set(p, new Set()); branches.get(p).add(child); if (keepSet.has(p)) break; } child = p; }
  }
  let kept = cands.filter((c) => keepSet.has(c.el)); const eligibleNodes = kept.length;
  if (kept.length > 256) { const prio = (c) => (c.ownSx || c.ownSy ? 0 : (c.box.y < vh ? (c.role === 'container' ? 2 : 1) : (c.role === 'container' ? 4 : 3))); kept = [...kept].sort((a, b) => prio(a) - prio(b) || a.idx - b.idx).slice(0, 256).sort((a, b) => a.idx - b.idx); }
  const slug = (s, n) => { const v = (s || '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[._-]+|[._-]+$/g, ''); return ((!v || !/^[a-z0-9]/.test(v)) ? 'n' + (v ? '-' + v : '') : v).slice(0, n); };
  const counts = new Map(), elToId = new Map(), domToId = new Map();
  for (const c of kept) {
    const lm = c.el.parentElement?.closest('header,nav,main,section,article,aside,footer,form')?.tagName.toLowerCase() || 'root', href = c.tag === 'a' ? (c.el.getAttribute('href') || '').split('?')[0].slice(0, 24) : '';
    const base = c.el.id ? slug(c.el.id, 42) : c.el.getAttribute('data-testid') ? slug(c.el.getAttribute('data-testid'), 42) : c.el.getAttribute('aria-label') ? slug(`${c.tag}-${c.el.getAttribute('aria-label')}`, 42) : slug(`${c.tag}-${lm}-${c.visText || c.el.getAttribute('alt') || c.el.getAttribute('placeholder') || c.el.getAttribute('name') || href || c.role}`, 42);
    const n = (counts.get(base) || 0) + 1; counts.set(base, n); c.nodeId = n === 1 ? base : `${base.slice(0, 64 - String(n).length - 1)}-${n}`;
    elToId.set(c.el, c.nodeId); if (c.el.id && !domToId.has(c.el.id)) domToId.set(c.el.id, c.nodeId);
  }
  for (const c of kept) { c.pid = null; for (let p = c.el.parentElement; p; p = p.parentElement) { if (elToId.has(p)) { c.pid = elToId.get(p); break; } } }
  const decoSet = new Set();
  for (let i = 0; i < kept.length; i++) {
    const a = kept[i]; if (cardLinks.has(a.el)) decoSet.add(a);
    if (a.inlineFlow) { for (let j = i + 1; j < kept.length; j++) { const b = kept[j]; if (b.inlineFlow && a.pid === b.pid && boxOv(a.box, b.box) > 1 && !a.lineRects.some((ra) => b.lineRects.some((rb) => boxOv(ra, rb) > 2))) { decoSet.add(a); decoSet.add(b); } } }
    if (a.role === 'media' && kept.some((o) => o !== a && ((o.role === 'media' && o.pid === a.pid && boxOv(a.box, o.box) > 1) || (TEXT_ROLES.has(o.role) && o.box.w * o.box.h > 0 && a.box.w * a.box.h >= 3 * o.box.w * o.box.h && boxOv(a.box, o.box) >= 0.8 * o.box.w * o.box.h)))) decoSet.add(a);
  }
  const hasCropAttr = (el) => el.hasAttribute('data-nfrd-crop') || el.hasAttribute('data-ux-crop');
  const isIntCrop = (c) => c.role === 'media' && (hasCropAttr(c.el) || ['cover','contain','scale-down','none'].includes(c.cs.objectFit) || Boolean(c.tag === 'img' && c.el.closest('picture')?.querySelector('source[media],source[srcset]')) || Boolean(c.box.clipped) || (['video','canvas'].includes(c.tag) && c.box.w >= 0.75 * vw));
  const isDestr = (c) => !c.noPtr && ['button','link'].includes(c.role) && (/\b(btn-danger|btn-destructive|destructive|danger)\b/i.test(typeof c.el.className === 'string' ? c.el.className : '') || /^(delete|remove|destroy|revoke|terminate|erase|purge|cancel subscription|close account)\b/i.test(`${c.visText} ${c.el.getAttribute('aria-label') || ''}`.trim()));
  const isCta = (c) => {
    if (c.noPtr || !['button','link'].includes(c.role) || cardLinks.has(c.el) || !c.visText || isDestr(c)) return false;
    const cls = typeof c.el.className === 'string' ? c.el.className : '', tp = (c.el.getAttribute('type') || '').toLowerCase();
    if (tp === 'submit' || /\b(btn-primary|cta-primary|primary-cta|button-primary)\b/i.test(cls) || c.el.hasAttribute('data-primary-cta')) return true;
    if (c.el.closest('nav,footer')) return false;
    const bg = parseRgba(c.cs.backgroundColor);
    return Boolean(bg && bg.a >= 0.85 && c.box.h >= 34 && c.box.w >= 72 && ((Math.max(bg.r, bg.g, bg.b) - Math.min(bg.r, bg.g, bg.b)) >= 40 || (bg.r + bg.g + bg.b) / 3 <= 45));
  };
  const ctas = kept.filter(isCta), foldCtas = ctas.filter((c) => c.box.y < vh), ctaSet = new Set(foldCtas.length > 0 ? foldCtas : ctas.slice(0, 1));
  const nodes = kept.map((c) => {
    const wrapped = c.role === 'label' ? c.el.querySelector('input,select,textarea') : null, labelFor = c.role === 'label' ? ((c.el.htmlFor && domToId.get(c.el.htmlFor)) || (wrapped && elToId.get(wrapped)) || null) : null;
    const overlay = cardLinks.has(c.el), nonText = overlay || (['button','link'].includes(c.role) && !c.visText), eo = effOpacity(c.el), anim = isAnim(c.el, eo);
    let fg = null, bg = null, bgKind = null;
    if (TEXT_ROLES.has(c.role) && !overlay) {
      if (nonText) {
        const ownBg = parseRgba(c.cs.backgroundColor);
        const svg = [...c.el.querySelectorAll('svg')].find((s) => { const sr = s.getBoundingClientRect(), scs = getComputedStyle(s); return sr.width > 0 && sr.height > 0 && scs.display !== 'none' && scs.visibility !== 'hidden' && parseFloat(scs.opacity) > 0; });
        const pbi = () => (c.el.parentElement ? resolveBgInfo(c.el.parentElement, c.box) : { bg: null, bg_kind: null });
        if (svg) {
          const bi = resolveBgInfo(svg, c.box); bg = bi.bg; bgKind = bi.bg_kind;
          if (bg) {
            const paint = (el) => { const s = getComputedStyle(el), st = s.stroke && s.stroke !== 'none' ? parseRgba(s.stroke) : null, fl = s.fill && s.fill !== 'none' ? parseRgba(s.fill) : null; return (st && st.a > 0.01) ? st : ((fl && fl.a > 0.01) ? fl : null); };
            const parts = [...svg.querySelectorAll('path,circle,rect,line,polyline,polygon,g')].filter((p) => { const pr = p.getBoundingClientRect(), pcs = getComputedStyle(p); return (pr.width > 0 || pr.height > 0) && !p.closest('defs,clippath,mask,pattern') && pcs.display !== 'none' && pcs.visibility !== 'hidden' && parseFloat(pcs.opacity) > 0; });
            let sc = null; for (const p of parts) { sc = paint(p); if (sc) break; }
            sc = sc || paint(svg) || parseRgba(getComputedStyle(svg).color);
            fg = fmtCol(sc ? { ...sc, a: sc.a * eo } : null);
          }
        } else if (ownBg && ownBg.a > 0.05 && c.cs.backgroundImage === 'none') {
          const bi = pbi(); bg = bi.bg; bgKind = bi.bg_kind;
          if (bg) fg = fmtCol({ ...ownBg, a: ownBg.a * eo });
        } else if ((parseFloat(c.cs.borderTopWidth) || 0) >= 1 && c.cs.borderTopStyle !== 'none') {
          const bdCol = parseRgba(c.cs.borderTopColor);
          if (bdCol && bdCol.a > 0.05) { const bi = pbi(); bg = bi.bg; bgKind = bi.bg_kind; if (bg) fg = fmtCol({ ...bdCol, a: bdCol.a * eo }); }
        }
      } else {
        const wtf = c.cs.webkitTextFillColor ? parseRgba(c.cs.webkitTextFillColor) : null, baseFg = wtf || parseRgba(c.cs.color), bi = resolveBgInfo(c.el, c.box);
        if (!wtf || wtf.a > 0.01) { fg = fmtCol(baseFg ? { ...baseFg, a: baseFg.a * eo } : null); bg = bi.bg; bgKind = bi.bg_kind; }
      }
    }
    const fsz = TEXT_ROLES.has(c.role) && !nonText ? (parseFloat(c.cs.fontSize) || 0) : 0, lhv = TEXT_ROLES.has(c.role) && !nonText ? (parseFloat(c.cs.lineHeight) || 0) : 0;
    const zi = c.cs.zIndex !== 'auto' ? Math.max(-100000, Math.min(100000, parseInt(c.cs.zIndex, 10) || 0)) : 0;
    const rawNat = (c.tag === 'img' && c.cs.objectFit === 'fill' && !hasCropAttr(c.el) && c.el.naturalWidth > 0 && c.el.naturalHeight > 0) ? (c.el.naturalWidth / c.el.naturalHeight) : 0;
    const nat = (rawNat > 0 && !(c.box.clipped && c.rawH > 0 && Math.abs(Math.log((c.rawW / c.rawH) / rawNat)) <= 0.02)) ? +rawNat.toFixed(4) : 0;
    return {
      id: c.nodeId, role: c.role, level: c.level || null, z_index: zi, parent_id: c.pid, label_for: labelFor, fg, bg, bg_kind: bgKind, animated: anim, inline_prose: c.inlineProse,
      rect: { x: +c.box.x.toFixed(1), y: +c.box.y.toFixed(1), w: +Math.max(0, c.box.w).toFixed(1), h: +Math.max(0, c.box.h).toFixed(1) },
      font_size_px: fsz > 0 ? +fsz.toFixed(1) : null, line_height_px: lhv > 0 ? +lhv.toFixed(1) : null, natural_aspect: nat > 0 ? nat : null,
      interactive: !c.noPtr && (['button','link','input'].includes(c.role) || Boolean(c.clickable_div)),
      primary_cta: ctaSet.has(c), destructive: isDestr(c), decorative_overlap: decoSet.has(c), non_text: nonText, responsive_crop: isIntCrop(c),
      clipped_by_ancestor: Boolean(c.box.clipped), scrollable_x: Boolean(c.ownSx || c.box.sx), scrollable_y: Boolean(c.ownSy || c.box.sy),
      overflow_x: !c.textHidden && (c.cs.overflowX === 'hidden' || c.cs.overflowX === 'clip') && c.el.clientWidth > 0 && c.el.scrollWidth > c.el.clientWidth + 2,
      overflow_y: !c.textHidden && (c.cs.overflowY === 'hidden' || c.cs.overflowY === 'clip') && c.el.clientHeight > 0 && c.el.scrollHeight > c.el.clientHeight + 2,
      clickable_div: Boolean(c.clickable_div)
    };
  });
  return { eligible_nodes: eligibleNodes, nodes };
}"""

STR_KEYS, NUM_KEYS = ("parent_id", "label_for", "fg", "bg", "bg_kind"), ("font_size_px", "line_height_px", "natural_aspect")
BOOL_KEYS = ("interactive", "primary_cta", "destructive", "decorative_overlap", "scrollable_x", "scrollable_y", "overflow_x", "overflow_y", "clickable_div", "sr_only", "clipped_by_ancestor", "non_text", "responsive_crop", "animated", "inline_prose")


@dataclass(frozen=True)
class CollectorConfig:
    url: str; out_scene: Path; screenshot_dir: Path | None; prefix: str; profile: str; scope: str
    ignore_https_errors: bool; viewports: list[tuple[str, int, int]]; browser_executable: str | None = None


def system_browser_candidates() -> list[str]:
    env_paths = [os.environ.get(k, "").strip() for k in CHROMIUM_ENV_KEYS]
    path_bins = [shutil.which(cmd) or "" for cmd in SYSTEM_BROWSER_CMDS]
    win_roots = [os.environ.get(k, "").strip() for k in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    win_paths = [os.path.join(r, "Google", "Chrome", "Application", "chrome.exe") for r in win_roots if r]
    return [p for p in (*env_paths, *path_bins, *MACOS_BROWSER_PATHS, *win_paths) if p]


def find_system_chromium(explicit: str | None = None) -> str | None:
    if explicit is not None and explicit.strip():
        target = explicit.strip()
        if not os.path.isfile(target):
            raise FileNotFoundError(f"browser executable not found: {target}")
        return target
    return next((cand for cand in system_browser_candidates() if os.path.isfile(cand)), None)


def launch_chromium(pw: Any, explicit: str | None = None) -> Any:
    if explicit is not None and explicit.strip():
        return pw.chromium.launch(headless=True, executable_path=find_system_chromium(explicit))
    env_bin = next((v for k in CHROMIUM_ENV_KEYS if (v := os.environ.get(k, "").strip()) and os.path.isfile(v)), None)
    if env_bin is not None:
        return pw.chromium.launch(headless=True, executable_path=env_bin)
    try:
        return pw.chromium.launch(headless=True)
    except Exception as exc:
        msg = str(exc)
        fb = find_system_chromium(None) if ("Please run the following command" in msg or "executable" in msg.lower()) else None
        if fb is not None:
            return pw.chromium.launch(headless=True, executable_path=fb)
        raise


def parse_scope(raw_scope: str) -> str:
    norm = raw_scope.strip().lower().replace("-", "_")
    if norm not in ("full_document", "viewport"):
        raise ValueError(f"unsupported --scope '{raw_scope}' (valid: full-document, viewport)")
    return norm


def parse_viewports(raw_csv: str) -> list[tuple[str, int, int]]:
    items = [tok.strip().lower() for tok in raw_csv.split(",") if tok.strip()]
    if not items or len(items) > MAX_VIEWPORTS:
        raise ValueError(f"expected 1..={MAX_VIEWPORTS} viewports, got {len(items)}")
    seen, specs = set(), []
    for tier in items:
        if tier not in VIEWPORT_SPECS or tier in seen:
            raise ValueError(f"invalid or duplicate viewport tier '{tier}'")
        seen.add(tier); specs.append((tier, *VIEWPORT_SPECS[tier]))
    return specs


def resolve_target_url(raw_url: str) -> str:
    trimmed = raw_url.strip()
    if not trimmed:
        raise ValueError("--url must not be empty")
    if trimmed.lower().startswith("data:text/html,"):
        head, body = trimmed.split(",", 1)
        return f"{head},{body.replace('#', '%23')}"
    if "://" in trimmed or trimmed.startswith(("data:", "about:")):
        return trimmed
    candidate = Path(trimmed)
    return candidate.resolve().as_uri() if candidate.exists() else trimmed


def compact_optional_fields(raw: dict[str, Any], node: dict[str, Any]) -> None:
    for key in STR_KEYS:
        val = raw.get(key)
        if isinstance(val, str) and 0 < len(val.encode("utf-8")) <= MAX_ID_LEN:
            node[key] = val
    for key in NUM_KEYS:
        val = raw.get(key)
        if isinstance(val, (int, float)) and val > 0:
            node[key] = float(val)
    for key in BOOL_KEYS:
        if raw.get(key) is True:
            node[key] = True


def compact_node(raw: dict[str, Any]) -> dict[str, Any]:
    r = raw["rect"]
    rect = {"x": float(r["x"]), "y": float(r["y"]), "w": max(0.0, float(r["w"])), "h": max(0.0, float(r["h"]))}
    node: dict[str, Any] = {"id": str(raw["id"])[:MAX_ID_LEN], "role": str(raw["role"]), "rect": rect}
    if raw.get("level") is not None:
        node["level"] = int(raw["level"])
    if int(raw.get("z_index") or 0) != 0:
        node["z_index"] = int(raw["z_index"])
    compact_optional_fields(raw, node)
    return node


def trim_widest_viewport(viewports: list[dict[str, Any]]) -> None:
    widest = max(viewports, key=lambda vp: len(vp["nodes"]))
    if len(widest["nodes"]) <= 1:
        raise ValueError("unable to fit UxSceneBundle within 64000 UTF-8 bytes")
    widest["nodes"] = widest["nodes"][:-1]
    widest["coverage"].update(collected_nodes=len(widest["nodes"]), truncated=True)
    valid_ids = {n["id"] for n in widest["nodes"]}
    for node in widest["nodes"]:
        for ref_key in ("parent_id", "label_for"):
            if node.get(ref_key) not in valid_ids:
                node.pop(ref_key, None)


def serialize_within_budget(bundle: dict[str, Any], max_bytes: int) -> bytes:
    pretty = (json.dumps(bundle, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    if len(pretty) <= max_bytes:
        return pretty
    compact = (json.dumps(bundle, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    while len(compact) > max_bytes:
        trim_widest_viewport(bundle["viewports"])
        compact = (json.dumps(bundle, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    return compact


def capture_viewport(browser: Any, cfg: CollectorConfig, spec: tuple[str, int, int], shot_path: Path | None) -> dict[str, Any]:
    tier, width, height = spec
    ctx = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1, ignore_https_errors=cfg.ignore_https_errors)
    try:
        page = ctx.new_page()
        page.goto(cfg.url, wait_until="load", timeout=45_000); page.wait_for_timeout(150)
        res: dict[str, Any] = page.evaluate(CAPTURE_DOM_JS, cfg.scope == "viewport")
        if shot_path is not None:
            shot_path.parent.mkdir(parents=True, exist_ok=True); page.screenshot(path=str(shot_path), full_page=False, type="png")
    finally:
        ctx.close()
    nodes = [compact_node(item) for item in res["nodes"][:MAX_NODES_PER_VIEWPORT]]
    collected, eligible = len(nodes), min(65_535, max(len(nodes), int(res["eligible_nodes"])))
    coverage = {"eligible_nodes": eligible, "collected_nodes": collected, "truncated": collected < eligible}
    vp: dict[str, Any] = {"tier": tier, "source": "dom", "width": float(width), "height": float(height), "nodes": nodes, "coverage": coverage}
    if shot_path is not None:
        vp["pixel_capture"] = {"width": int(width), "height": int(height), "dpr": 1.0, "full_page": False}
    return vp


def collect_bundle(cfg: CollectorConfig) -> bytes:
    if sync_playwright is None:
        raise RuntimeError(PLAYWRIGHT_MISSING_ERR)
    viewports: list[dict[str, Any]] = []
    with sync_playwright() as pw:
        browser = launch_chromium(pw, cfg.browser_executable)
        try:
            for spec in cfg.viewports:
                shot = cfg.screenshot_dir / f"{cfg.prefix}_{spec[0]}.png" if cfg.screenshot_dir else None
                viewports.append(capture_viewport(browser, cfg, spec, shot))
        finally:
            browser.close()
    return serialize_within_budget({"scene_version": SCENE_VERSION, "profile": cfg.profile, "scope": cfg.scope, "viewports": viewports}, MAX_BUNDLE_BYTES)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Capture multi-viewport DOM geometry into a UxSceneBundle v1 JSON file.")
    parser.add_argument("--url", required=True, help="HTTP(S) URL, file:// URI, data: URI, or local HTML file.")
    parser.add_argument("--out-scene", required=True, help="Output path for UxSceneBundle v1 JSON (<= 64,000 bytes).")
    parser.add_argument("--screenshot-dir", default=None, help="Optional directory for <prefix>_<tier>.png screenshots.")
    parser.add_argument("--prefix", default="capture", help="Screenshot filename prefix (default: capture).")
    parser.add_argument("--profile", default="universal-accessible", help="NFRD design profile ID.")
    parser.add_argument("--scope", default="full-document", choices=("full-document", "full_document", "viewport"), help="Analysis scope.")
    parser.add_argument("--ignore-https-errors", action="store_true", help="Ignore HTTPS certificate errors.")
    parser.add_argument("--browser-executable", default=None, help="Explicit Chromium/Chrome executable path.")
    parser.add_argument("--viewports", default="phone,tablet,desktop,ultrawide", help="Comma-separated viewport tiers.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        profile = args.profile.strip()
        if not profile or len(profile.encode("utf-8")) > MAX_ID_LEN:
            raise ValueError("--profile must be 1..=64 UTF-8 bytes")
        shot_dir = Path(args.screenshot_dir) if args.screenshot_dir else None
        cfg = CollectorConfig(resolve_target_url(args.url), Path(args.out_scene), shot_dir, args.prefix.strip() or "capture", profile, parse_scope(args.scope), bool(args.ignore_https_errors), parse_viewports(args.viewports), args.browser_executable)
        payload = collect_bundle(cfg)
        cfg.out_scene.parent.mkdir(parents=True, exist_ok=True); cfg.out_scene.write_bytes(payload)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
