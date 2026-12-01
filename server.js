// Flitcode Gateway - free, self-hosted UPI payment gateway. Zero dependencies.
// Run: node server.js   (Node 18+)
// Money goes straight from customer to merchant's own UPI ID. Gateway never holds funds.
const http = require('http'), https = require('https'), fs = require('fs'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const BASE = process.env.BASE_URL || `http://localhost:${PORT}`;
const DB_FILE = process.env.DB_FILE || 'data.json';
const EXPIRY_MIN = 30;

let db = { merchants: {}, orders: {}, sessions: {}, receivers: {}, transfers: {} };
try { db = JSON.parse(fs.readFileSync(DB_FILE)); } catch {}
db.receivers = db.receivers || {}; db.transfers = db.transfers || {};
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db));
const rid = (p, n = 8) => p + crypto.randomBytes(n).toString('hex');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const hash = (pw, salt = crypto.randomBytes(8).toString('hex')) => salt + ':' + crypto.scryptSync(pw, salt, 32).toString('hex');
const verify = (pw, h) => { const a = Buffer.from(hash(pw, h.split(':')[0])), b = Buffer.from(h); return a.length === b.length && crypto.timingSafeEqual(a, b); };

// Bank account numbers are encrypted at rest (AES-256-GCM). SET SECRET_KEY in production and never change it.
const KEY = crypto.createHash('sha256').update(process.env.SECRET_KEY || 'CHANGE_ME_SET_SECRET_KEY').digest();
const enc = s => { if (!s) return ''; const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv), e = Buffer.concat([c.update(String(s), 'utf8'), c.final()]); return [iv, c.getAuthTag(), e].map(x => x.toString('hex')).join('.'); };
const dec = s => { if (!s) return ''; try { const [iv, t, e] = s.split('.').map(x => Buffer.from(x, 'hex')); const d = crypto.createDecipheriv('aes-256-gcm', KEY, iv); d.setAuthTag(t); return Buffer.concat([d.update(e), d.final()]).toString('utf8'); } catch { return ''; } };
const mask = s => s ? '•••• ' + String(s).slice(-4) : '';

const ICONS = { '192': 'iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAAWfmNhQlgAABZ+anVtYgAAAB5qdW1kYzJwYQARABCAAACqADibcQNjMnBhAAAAFlhqdW1iAAAAR2p1bWRjMm1hABEAEIAAAKoAOJtxA3VybjpjMnBhOmVjY2M1ZTA2LTM3NzgtNDg1My1iZWNkLWM1MjIxMWY4OGJjNwAAAAOTanVtYgAAAClqdW1kYzJhcwARABCAAACqADibcQNjMnBhLmFzc2VydGlvbnMAAAAAuGp1bWIAAABEanVtZGNib3IAEQAQgAAAqgA4m3ETYzJwYS5pbmdyZWRpZW50LnYzAAAAABhjMnNopetPrLr93R44fxrvnMvX5QAAAGxjYm9yo2lkYzpmb3JtYXRpaW1hZ2UvcG5namluc3RhbmNlSUR4LHhtcDppaWQ6NjM3YTRhMWQtOTIwOC00MTc4LWJmNmYtMGYzYzhhOWYxYTVmbHJlbGF0aW9uc2hpcGhwYXJlbnRPZgAAAeJqdW1iAAAAQWp1bWRjYm9yABEAEIAAAKoAOJtxE2MycGEuYWN0aW9ucy52MgAAAAAYYzJzaF1o6nbNh/P0a+dy6989McQAAAGZY2JvcqJnYWN0aW9uc4KiZmFjdGlvbmtjMnBhLm9wZW5lZGpwYXJhbWV0ZXJzoWtpbmdyZWRpZW50c4GiY3VybHgtc2VsZiNqdW1iZj1jMnBhLmFzc2VydGlvbnMvYzJwYS5pbmdyZWRpZW50LnYzZGhhc2hYIE/dmPD+qg2b50E9lSmR6VE1NaIjOFUor7WZihmVB9t3pGZhY3Rpb254HWNvbS5hbnRocm9waWMuY2xhdWRlLnByb3ZpZGVkanBhcmFtZXRlcnOheB9jb20uYW50aHJvcGljLm9yaWdpbi1jb25maWRlbmNlZ3Vua25vd25rZGVzY3JpcHRpb254ZkNsYXVkZSBwcm92aWRlZCB0aGlzIGZpbGUgYXQgdGhlIHJlcXVlc3Qgb2YgYSB1c2VyIGFuZCBtYXkgaGF2ZSBjcmVhdGVkIG9yIG1vZGlmaWVkIHRoZSBmaWxlIGNvbnRlbnRzLm1zb2Z0d2FyZUFnZW50oWRuYW1lZkNsYXVkZXJhbGxBY3Rpb25zSW5jbHVkZWT1AAAAyGp1bWIAAABAanVtZGNib3IAEQAQgAAAqgA4m3ETYzJwYS5oYXNoLmRhdGEAAAAAGGMyc2i0WAVdXU1rH9IwR13+STCZAAAAgGNib3KlY2FsZ2ZzaGEyNTZjcGFkTQAAAAAAAAAAAAAAAABkaGFzaFggd9BEOd6r5QQ42rS992eAfmV6mVi4eAfyBoxqy0lwf69kbmFtZW5qdW1iZiBtYW5pZmVzdGpleGNsdXNpb25zgaJlc3RhcnQYIWZsZW5ndGgZFooAAAI+anVtYgAAACdqdW1kYzJjbAARABCAAACqADibcQNjMnBhLmNsYWltLnYyAAAAAg9jYm9ypWNhbGdmc2hhMjU2aXNpZ25hdHVyZXhNc2VsZiNqdW1iZj0vYzJwYS91cm46YzJwYTplY2NjNWUwNi0zNzc4LTQ4NTMtYmVjZC1jNTIyMTFmODhiYzcvYzJwYS5zaWduYXR1cmVqaW5zdGFuY2VJRHgseG1wOmlpZDoxZjAyN2I4NS00NDAzLTRhOTAtOWRmZS04MTg1NWFiMjUyNzNyY3JlYXRlZF9hc3NlcnRpb25zg6JjdXJseC1zZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jMnBhLmluZ3JlZGllbnQudjNkaGFzaFggT92Y8P6qDZvnQT2VKZHpUTU1oiM4VSivtZmKGZUH23eiY3VybHgqc2VsZiNqdW1iZj1jMnBhLmFzc2VydGlvbnMvYzJwYS5hY3Rpb25zLnYyZGhhc2hYIAHbBhjxeXX4vgLOM1sGcQKitDQi3TQCvKPc4c7gtmYmomN1cmx4KXNlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuaGFzaC5kYXRhZGhhc2hYILy4ggOs4AMRn4j92aCPoiT/GHY9IGVwn6Frzekk3P5wdGNsYWltX2dlbmVyYXRvcl9pbmZvo2RuYW1lb0FudGhyb3BpYyBGaWxlc2d2ZXJzaW9uZTEuMC4wa3NwZWNWZXJzaW9uZTIuNC4wAAAQOGp1bWIAAAAoanVtZGMyY3MAEQAQgAAAqgA4m3EDYzJwYS5zaWduYXR1cmUAAAAQCGNib3LShFkCEqIBJhghWQIKMIICBjCCAY2gAwIBAgIUQOWgCu7COdC+uIP6BkIFPWdVEwAwCgYIKoZIzj0EAwMwSTEXMBUGA1UEChMOQW50aHJvcGljLCBQQkMxLjAsBgNVBAMTJUFudGhyb3BpYyBDb250ZW50IENyZWRlbnRpYWxzIFJvb3QgQ0EwHhcNMjYwODA3MTg0MzU2WhcNMjgwODA2MTk0MzU2WjBEMRcwFQYDVQQKEw5BbnRocm9waWMsIFBCQzEpMCcGA1UEAxMgQW50aHJvcGljIENsYXVkZSBDb250ZW50IFNpZ25pbmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASYegpry1AYBRTVNL1CpTlbROnY3dey+UrsF9C3phYrATN3ZHf93Mo8RQN0KOUuOn19P4oWNFWe5n2/She9N7eTo1gwVjAOBgNVHQ8BAf8EBAMCB4AwFQYDVR0lBA4wDAYKKwYBBAGD6F4CATAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFM5R4gSBTmRbI/jjxM+aPpzB11zCMAoGCCqGSM49BAMDA2cAMGQCMDFzHRSeAXrSy1WOzkbhPZ6Km2wGTmZ/2gK18k8BQGXyqz88Rdrz6CTX9flAnYNVxgIwcF9c3fVhqmJKpi+UhasNUMko69cyX6STPfta3Q8EjyzDjzoyrol46FP6VFHhvUcJoWNwYWRZDZ4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2WEAKJbKb/RxvOwudxkZp5zcfYhTtYEShXuyIxm9K4mBQOVIsQgs1XmsuTiJaTHrqdDEA21hPXi/d/pIyiD1PiycgSXpE6AAABEpJREFUeJzt3D1uXGUYhmEbWbJEitQp0lOwFVhAVpAiRQokkFhBpBQpKKgRQuwrO4DKEgWFJWvkoBjn+X6eM76uBYxn3nOf94x9Znz57PmLC/hSX+1+AhybgIgIiIiAiAiIiICICIiIgIgIiIiAiAiIiICICIiIgIgIiIiAiAiIiICICIiIgIgIiIiAiFztfgKf8/blH7ufQosPH1/tfgr/7bLte2GieVBVTC0B6eYLNJS0OSDdDLGxpJ1votUzysZJ7tlA0plk/SrasIHUM8/62S7dQNJZZtkqWreB1LPSsmkvCkg9662Z+YqA1LPLgslPD0g9e82e/9yA1NNg6lGYGJB6esw7Fj7OQWRWQNZPm0lHZEpA6uk047i4hBEZH5D102z40Rl8L2xZPQ2fpRruiNOr/kz0PWcZzanTF3iURX6MgM4+nU/dvuT+jEZewma82ieYzqeaB1v9W5h6bjXPoTeg5qmtVzuNYZewgWu2dlgN2uZct4HU83lt86kLiGPpCqjt9OpUNaUxAQ25MFfNpdyQWQ05ai0bSD2PVTKxloA4qIqASk6mw2mYW0VAHNf+gBpOo+PaPr39AXFoAiIiICKbA9p+CT8De2doAxEREBEBEREQkWN8KyN088uv/3z3/fqfe/n3X19/+836n7uSDUREQEQERERARAREREBEBEREQEQERERARJ7ErYxHuf7xh6s/2/+tUw8biIiAiAiIiICICIiIgIgIiIiAiAiIiICICIiIe2H33bx7f/Puff441z//dPX7b/njlLOBiAiIiICICIiIgIgIiIiAiAiIiICICIiIWxn3+VrPo9hARAREREBEBEREQEQERERARAREREBEBEREQEQERERARAREREBEBEREQEQERERARAREREBEBEREQESexPfCrt+8vn7zevezOE82EBEBEREQEQERERARAREREJHNAb196T/xpPbO0AYiIiAiAiKyPyBvgxLbp7c/IA6tIqDtp9FBNcytIiCOqyWghpPpWEomNiagDx9f5Q9SMpFDGDKrIUetZQPd0tD/UTWlroA4nLqAqk6vQm3zuXz2/MWoxxr72oZcoc9J53jrNtCdtlNtr9pp9AZ0UTy1xZrnMPISdjHtpT7Zy1n/PI/xxcLbOT6pjJq3zqljBHTrdKZnGdNRojk1+BJ2ccwpPCljz73xb6LPcjecjeFHp/q3MPpNCcgS6jTjuMzaQBpqM+mIuIQRmRiQJdRj3rGYu4E01GDqUZh+CdPQXrPnv+I9kIZ2WTD5RW+iNbTempmv+y1MQystm/b4e2EPcrNsqsUn6oa/A1lF86yf7YYNdMcqGmjXabnzL9FW0SgbJ7lzA52yjb5AwxnYEtAdJT2ooZs7dQGdEtOdqmhOVQdEPx/nICIgIgIiIiAiAiIiICICIiIgIgIiIiAiAiIiICICIiIgIgIiIiAiAiIiICICIiIgIgIi8i9ZxOm346DS2wAAAABJRU5ErkJggg==', '512': 'iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAIAAAB7GkOtAAAWfmNhQlgAABZ+anVtYgAAAB5qdW1kYzJwYQARABCAAACqADibcQNjMnBhAAAAFlhqdW1iAAAAR2p1bWRjMm1hABEAEIAAAKoAOJtxA3VybjpjMnBhOmZkZjRmODM0LTgxMmYtNGFlOC05YWFkLWU4ZjgwYmNmM2JjYwAAAAOTanVtYgAAAClqdW1kYzJhcwARABCAAACqADibcQNjMnBhLmFzc2VydGlvbnMAAAAAuGp1bWIAAABEanVtZGNib3IAEQAQgAAAqgA4m3ETYzJwYS5pbmdyZWRpZW50LnYzAAAAABhjMnNoQjw4GMFFVFoju57yyQRe6AAAAGxjYm9yo2lkYzpmb3JtYXRpaW1hZ2UvcG5namluc3RhbmNlSUR4LHhtcDppaWQ6MzM4ZWMxOTktOTkwZS00ZGJkLTlhZGEtZThhMzI3MWRlMTk2bHJlbGF0aW9uc2hpcGhwYXJlbnRPZgAAAeJqdW1iAAAAQWp1bWRjYm9yABEAEIAAAKoAOJtxE2MycGEuYWN0aW9ucy52MgAAAAAYYzJzaGisPlVCoRSceiEqbly8zO8AAAGZY2JvcqJnYWN0aW9uc4KiZmFjdGlvbmtjMnBhLm9wZW5lZGpwYXJhbWV0ZXJzoWtpbmdyZWRpZW50c4GiY3VybHgtc2VsZiNqdW1iZj1jMnBhLmFzc2VydGlvbnMvYzJwYS5pbmdyZWRpZW50LnYzZGhhc2hYIE6UUJ1tEibhk0+4wi31x9gUa9XaZwcsGtBNVMEECq5qpGZhY3Rpb254HWNvbS5hbnRocm9waWMuY2xhdWRlLnByb3ZpZGVkanBhcmFtZXRlcnOheB9jb20uYW50aHJvcGljLm9yaWdpbi1jb25maWRlbmNlZ3Vua25vd25rZGVzY3JpcHRpb254ZkNsYXVkZSBwcm92aWRlZCB0aGlzIGZpbGUgYXQgdGhlIHJlcXVlc3Qgb2YgYSB1c2VyIGFuZCBtYXkgaGF2ZSBjcmVhdGVkIG9yIG1vZGlmaWVkIHRoZSBmaWxlIGNvbnRlbnRzLm1zb2Z0d2FyZUFnZW50oWRuYW1lZkNsYXVkZXJhbGxBY3Rpb25zSW5jbHVkZWT1AAAAyGp1bWIAAABAanVtZGNib3IAEQAQgAAAqgA4m3ETYzJwYS5oYXNoLmRhdGEAAAAAGGMyc2heCV7zufdGr5E7wrq0e1LrAAAAgGNib3KlY2FsZ2ZzaGEyNTZjcGFkTQAAAAAAAAAAAAAAAABkaGFzaFggZqGsHzG13eFScbHMnI+cmZGIsvXuWPqk3t4P9LAfw6FkbmFtZW5qdW1iZiBtYW5pZmVzdGpleGNsdXNpb25zgaJlc3RhcnQYIWZsZW5ndGgZFooAAAI+anVtYgAAACdqdW1kYzJjbAARABCAAACqADibcQNjMnBhLmNsYWltLnYyAAAAAg9jYm9ypWNhbGdmc2hhMjU2aXNpZ25hdHVyZXhNc2VsZiNqdW1iZj0vYzJwYS91cm46YzJwYTpmZGY0ZjgzNC04MTJmLTRhZTgtOWFhZC1lOGY4MGJjZjNiY2MvYzJwYS5zaWduYXR1cmVqaW5zdGFuY2VJRHgseG1wOmlpZDo1MjFhNDUyYi04MGNhLTQxZDEtOGVmZC0yYWNiMThlMjFkMDlyY3JlYXRlZF9hc3NlcnRpb25zg6JjdXJseC1zZWxmI2p1bWJmPWMycGEuYXNzZXJ0aW9ucy9jMnBhLmluZ3JlZGllbnQudjNkaGFzaFggTpRQnW0SJuGTT7jCLfXH2BRr1dpnBywa0E1UwQQKrmqiY3VybHgqc2VsZiNqdW1iZj1jMnBhLmFzc2VydGlvbnMvYzJwYS5hY3Rpb25zLnYyZGhhc2hYIGOIRjOyS9XXoFrbfU5VPG34PU6g2GqeoyJ3pB6BMx6QomN1cmx4KXNlbGYjanVtYmY9YzJwYS5hc3NlcnRpb25zL2MycGEuaGFzaC5kYXRhZGhhc2hYIMkn39ShngCuY3QG4Icb6zIknl3Az7OFrCN8Tl0c3vBEdGNsYWltX2dlbmVyYXRvcl9pbmZvo2RuYW1lb0FudGhyb3BpYyBGaWxlc2d2ZXJzaW9uZTEuMC4wa3NwZWNWZXJzaW9uZTIuNC4wAAAQOGp1bWIAAAAoanVtZGMyY3MAEQAQgAAAqgA4m3EDYzJwYS5zaWduYXR1cmUAAAAQCGNib3LShFkCEqIBJhghWQIKMIICBjCCAY2gAwIBAgIUQOWgCu7COdC+uIP6BkIFPWdVEwAwCgYIKoZIzj0EAwMwSTEXMBUGA1UEChMOQW50aHJvcGljLCBQQkMxLjAsBgNVBAMTJUFudGhyb3BpYyBDb250ZW50IENyZWRlbnRpYWxzIFJvb3QgQ0EwHhcNMjYwODA3MTg0MzU2WhcNMjgwODA2MTk0MzU2WjBEMRcwFQYDVQQKEw5BbnRocm9waWMsIFBCQzEpMCcGA1UEAxMgQW50aHJvcGljIENsYXVkZSBDb250ZW50IFNpZ25pbmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASYegpry1AYBRTVNL1CpTlbROnY3dey+UrsF9C3phYrATN3ZHf93Mo8RQN0KOUuOn19P4oWNFWe5n2/She9N7eTo1gwVjAOBgNVHQ8BAf8EBAMCB4AwFQYDVR0lBA4wDAYKKwYBBAGD6F4CATAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFM5R4gSBTmRbI/jjxM+aPpzB11zCMAoGCCqGSM49BAMDA2cAMGQCMDFzHRSeAXrSy1WOzkbhPZ6Km2wGTmZ/2gK18k8BQGXyqz88Rdrz6CTX9flAnYNVxgIwcF9c3fVhqmJKpi+UhasNUMko69cyX6STPfta3Q8EjyzDjzoyrol46FP6VFHhvUcJoWNwYWRZDZ4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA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AgAQJQAAUQIAECUAAFECABAlAABRAgAQJQAAUQIAECUAAFECABAlAABRAgAQJQAAUa+PfgDYxJe//MUX//j70U8Bp+YNACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIOr10Q8Am/jn7/909CNc5Ud//MOPf/P10U/BcN4AAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAol4f/QCwiS9/+Ysv/vH3o58CTs0bAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAEQJAECUAABECQBAlAAARAkAQJQAAES9PvoBmOxHf/nzm5/+5OinAO7nDQAgSgAAogQAIEoAAKIEACBKAACiBAAgSgAAogQAIEoAAKIEACBKAG7vm6++O/oRYCCbdXMCABAlAABRAgAQJQAAUQIAECUAm/DPFeC27NQWBAAgSgAAogQAIEoAtuInS7gV27QRAQCIEgCAKAHYkPdWuJ492o4AAEQJAECUAGzL2ytcwwZtSgAAogRgc77CwMvYna0JAECUAABECcAevMnCc9maHQgAQJQA7MTXGXg6+7IPAdiPmYansCm7EQCAqFUD8O33Xx/9CC/hqw08bNEdWfQirRoAAK4kAHtb9AsO7MB27EwADmDK4S57sT8BOIZZh4/ZiEMIAECUABzGVx54zy4cZeEALPrvrj5m7mHAFqx7ixYOwAwDph9ezPwfSwCOZwdoMvmHE4BTsAnUmPkzEACAqLUDsO7fXu7yhYiOSdO+9BV6ffQD8IP3W7H0PMHDJp3+AdZ+AxjJhjCV2T4bATgje8I8pvqElg/A1B9MbAuTTJ3n1e/P8gEYbOrOUGOST8sfgU/Nn4VZmtN/chPeAMbfR1vEisbP7YDLMyEABeN3iWFM7BL8BLQMPwexBKd/Ia/evH139DPcRmrsZIATsoPL8RPQklKbxhLM5IrmvAFckiM442sIS7N36/I3gLV92L0xE8kqgnd/HgEYwp+I2Y3TP8aon4AuRvN/lICbs1zvTVoubwAz+WmIW3H3B5v2BnAxr58nBjyRJfqcYUvkDSDk7lYPm2ZexrnPGvgGcDHQwAbmfWHyH4IBRM0MwLxQA8caeVVmBgCAR40NwMhcA4eYek/GBgCAh00OwNRoA3safEkmB+Ay+pMDdjD7hgwPAACfMz8AswMObGf89ZgfAADulQjA+IwDN1e4G4kAXBqfJXArkYtRCcAl84kCV+rcilAAAPhYKwCdsAMvk7oSrQBcYp8u8Cy1+5ALwKX3GQNPEbwMxQAAcMkGIJh64AHNmxANwKX6eQN3Za9BNwCX8KcOfFC+A+kAXNqfPRC/APUAXPITAFl2XwAuF3MAPbb+IgAfmAbosO/vCcAPzAQU2PQPBOD/mAyYzY5/TAA+ZT5gKtv9CQG4hymBeez1XQJwP7MCk9joe7168/bd0c9wat989d3RjwC8nNP/AG8AjzA9sC77+zABeJwZghXZ3Ef5CegZ/BwES3D6n8gbwDOYKjg/e/p0AvA8ZgvOzIY+i5+AXsjPQXAqTv8LCMBVZAAO5/S/mJ+ArmLy4Fh28BreAG7DqwDszOm/ngDckgzADpz+WxGA25MB2IjTf1sCsBUZgBty+rcgANuSAbiS078dAdiJEsCzuPs7EIBdyQA8yunfjQAcQwngE+7+/gTgYEpAnLt/IAE4ETEgwtE/CQE4Lz1gDBf/nARgMarAybn1CxEAgCj/N1CAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAIAoAQCIEgCAKAEAiBIAgCgBAIgSAICo/wCDmVrw+m0gQwAAAABJRU5ErkJggg==' };
const readBody = req => new Promise(r => {
  let b = '';
  req.on('data', c => { b += c; if (b.length > 1e5) req.destroy(); });
  req.on('end', () => { try { r((req.headers['content-type'] || '').includes('json') ? JSON.parse(b || '{}') : Object.fromEntries(new URLSearchParams(b))); } catch { r({}); } });
});
const cookies = req => Object.fromEntries((req.headers.cookie || '').split('; ').filter(Boolean).map(c => c.split('=')));
const me = req => db.merchants[db.sessions[cookies(req).sid]];
const byKey = req => { const k = (req.headers.authorization || '').replace('Bearer ', ''); return Object.values(db.merchants).find(m => m.apiKey === k); };

const send = (res, code, body, type = 'text/html; charset=utf-8', extra = {}) => { res.writeHead(code, { 'content-type': type, ...extra }); res.end(body); };
const json = (res, code, o) => send(res, code, JSON.stringify(o), 'application/json');
const redirect = (res, to, extra = {}) => { res.writeHead(302, { location: to, ...extra }); res.end(); };

const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#0B0F19"><link rel="icon" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png">
<style>:root{--bg:#0B0F19;--card:#141b2d;--cy:#00F0FF;--pu:#7B2CBF;--ye:#FFD166;--tx:#e8ecf5;--mu:#8b95ad}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--tx);padding:16px;max-width:900px;margin:auto}
h1,h2{margin:.3em 0}h1 span{color:var(--cy)}.card{background:var(--card);border-radius:14px;padding:16px;margin:12px 0}
input,button,select{font:inherit;padding:10px;border-radius:8px;border:1px solid #2a3552;background:#0e1424;color:var(--tx);width:100%;margin:4px 0}
button,.btn{background:linear-gradient(90deg,var(--pu),var(--cy));color:#fff;border:0;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block;text-align:center;padding:10px 14px;border-radius:8px}
button.sm{width:auto;padding:6px 10px;font-size:13px}.red{background:#c0392b}.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.stat b{display:block;font-size:22px;color:var(--ye)}.mu{color:var(--mu);font-size:13px}.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:8px;border-bottom:1px solid #223;text-align:left;white-space:nowrap}.tag{padding:2px 8px;border-radius:99px;font-size:12px;background:#2a3552}
.paid{background:#1e7b4a}.failed,.expired{background:#7b1e1e}.submitted{background:#8a6d1a}code{background:#0e1424;padding:2px 6px;border-radius:6px;word-break:break-all}</style></head><body>${body}<script>if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{})</script></body></html>`;

function setStatus(o, status, utr) {
  if (o.status === 'paid') return;
  o.status = status; if (utr) o.utr = utr; o.updated = Date.now(); save();
  const m = db.merchants[o.mid];
  if (!m || !m.webhook) return;
  const payload = JSON.stringify({ event: 'payment.' + status, order_id: o.id, amount: o.amount, ref: o.ref, utr: o.utr || null });
  const sig = crypto.createHmac('sha256', m.secret).update(payload).digest('hex');
  try {
    const u = new URL(m.webhook);
    (u.protocol === 'https:' ? https : http).request(u, { method: 'POST', headers: { 'content-type': 'application/json', 'x-flit-signature': sig } }).on('error', () => {}).end(payload);
  } catch {}
}
const live = o => (o.status === 'pending' && Date.now() > o.created + EXPIRY_MIN * 60000) ? (o.status = 'expired', save(), o) : o;
const newOrder = (m, amount, ref, ret) => {
  const o = { id: rid('ord_', 6), mid: m.id, amount: Math.round(amount * 100) / 100, ref: ref || '', ret: ret || '', status: 'pending', created: Date.now() };
  db.orders[o.id] = o; save(); return o;
};

// ---------- pages ----------
const home = () => page('FlitPay', `<div style="text-align:center;padding:30px 0"><h1 style="font-size:34px">Flit<span>Pay</span></h1>
<p style="font-size:18px">Accept and send UPI payments. <b style="color:var(--ye)">Zero fees.</b></p>
<p class="mu">Money moves directly between bank accounts and UPI apps. We never hold your funds.</p>
<p><a class="btn" href="/register">Get started free</a> &nbsp; <a class="btn" style="background:#2a3552" href="/login">Login</a></p></div>
<div class="grid"><div class="card"><h2>Receive</h2><p class="mu">Payment links, UPI QR checkout, API and signed webhooks.</p></div>
<div class="card"><h2>Send</h2><p class="mu">Save receivers' UPI or bank details and pay them in two taps from your own UPI app.</p></div>
<div class="card"><h2>Dashboard</h2><p class="mu">Track every payment received and sent in one place.</p></div></div>`);

const auth = (mode, err = '') => page(mode === 'login' ? 'Login' : 'Sign up', `<h1 style="text-align:center"><a href="/" style="color:inherit;text-decoration:none">Flit<span>Pay</span></a></h1>
<form class="card" style="max-width:380px;margin:20px auto" method="post" action="/${mode}"><h2>${mode === 'login' ? 'Login' : 'Create account'}</h2>${err ? `<p style="color:var(--ye)">${esc(err)}</p>` : ''}
${mode === 'register' ? '<input name="name" placeholder="Business name" required>' : ''}<input name="email" type="email" placeholder="Email" required><input name="password" type="password" minlength="6" placeholder="Password" required><button>${mode === 'login' ? 'Login' : 'Sign up'}</button>
<p class="mu">${mode === 'login' ? 'New here? <a href="/register" style="color:var(--cy)">Create account</a>' : 'Already registered? <a href="/login" style="color:var(--cy)">Login</a>'}</p></form>`);

const payeeOf = r => r.upi ? r.upi : `${dec(r.acct)}@${r.ifsc}.ifsc.npci`;
const tag = s => `<span class="tag ${s}">${s}</span>`;
const fmt = t => new Date(t).toLocaleString('en-IN');

function dashboard(m, tab = 'overview') {
  const head = `<h1>Flit<span>Pay</span></h1><p class="mu">${esc(m.name)} · <a href="/logout" style="color:var(--cy)">Logout</a></p><div style="display:flex;gap:6px;flex-wrap:wrap;margin:10px 0">${[['overview', 'Receive'], ['send', 'Send'], ['receivers', 'Receivers'], ['settings', 'Settings']].map(([k, l]) => `<a class="btn" style="padding:6px 14px;${tab === k ? '' : 'background:#2a3552'}" href="/dashboard?tab=${k}">${l}</a>`).join('')}</div>`;
  const bank = m.bank || {};
  if (tab === 'settings') return page('Settings', head + `<form class="card" method="post" action="/dashboard/settings"><h2>Your payment details</h2>
<label class="mu">UPI ID (customers pay you here)</label><input name="upi" value="${esc(m.upi)}" placeholder="name@bank" required>
<label class="mu">Payee name</label><input name="payee" value="${esc(m.payee || m.name)}">
<label class="mu">Webhook URL (optional)</label><input name="webhook" value="${esc(m.webhook)}" placeholder="https://yoursite.com/webhook">
<h2>Bank account</h2><input name="holder" value="${esc(bank.holder)}" placeholder="Account holder name"><input name="bank" value="${esc(bank.name)}" placeholder="Bank name">
<input name="acct" inputmode="numeric" placeholder="${esc(bank.acct ? 'Saved: ' + mask(dec(bank.acct)) + ' (leave blank to keep)' : 'Account number')}"><input name="ifsc" value="${esc(bank.ifsc)}" placeholder="IFSC (e.g. SBIN0001234)">
<button>Save</button><p class="mu">Account numbers are encrypted before saving.</p></form>`);

  if (tab === 'receivers') {
    const rs = Object.values(db.receivers).filter(r => r.mid === m.id);
    const rows = rs.map(r => `<tr><td>${esc(r.name)}</td><td>${r.upi ? esc(r.upi) : '-'}</td><td>${r.acct ? esc(r.bank) + ' ' + mask(dec(r.acct)) + ' · ' + esc(r.ifsc) : '-'}</td><td><form method="post" action="/dashboard/receivers/${r.id}/delete"><button class="sm red">Delete</button></form></td></tr>`).join('');
    return page('Receivers', head + `<form class="card" method="post" action="/dashboard/receivers"><h2>Add receiver</h2><input name="name" placeholder="Receiver name" required>
<input name="upi" placeholder="UPI ID (name@bank)"><p class="mu" style="margin:2px">or bank details</p><input name="bank" placeholder="Bank name"><input name="acct" inputmode="numeric" placeholder="Account number"><input name="ifsc" placeholder="IFSC">
<button>Save receiver</button></form><div class="card"><h2>Saved receivers</h2><div class="tw"><table><tr><th>Name</th><th>UPI</th><th>Bank</th><th></th></tr>${rows || '<tr><td colspan=4 class="mu">No receivers yet</td></tr>'}</table></div></div>`);
  }

  if (tab === 'send') {
    const rs = Object.values(db.receivers).filter(r => r.mid === m.id);
    const ts = Object.values(db.transfers).filter(t => t.mid === m.id).sort((a, b) => b.created - a.created).slice(0, 100);
    const rows = ts.map(t => `<tr><td><a href="/dashboard/transfer/${t.id}" style="color:var(--cy)">${t.id}</a></td><td>${esc(t.rname)}</td><td>₹${t.amount.toFixed(2)}</td><td>${tag(t.status)}</td><td>${esc(t.utr || '')}</td><td>${fmt(t.created)}</td></tr>`).join('');
    return page('Send', head + `${rs.length ? `<form class="card" method="post" action="/dashboard/send"><h2>Send money</h2><select name="rid">${rs.map(r => `<option value="${r.id}">${esc(r.name)} (${r.upi ? esc(r.upi) : 'bank ' + mask(dec(r.acct))})</option>`).join('')}</select>
<input name="amount" type="number" step="0.01" min="1" placeholder="Amount ₹" required><input name="note" placeholder="Note (optional)"><button>Continue to pay</button>
<p class="mu">You approve the payment with your own UPI PIN. We never touch your money.</p></form>` : '<div class="card">Add a receiver first. <a href="/dashboard?tab=receivers" style="color:var(--cy)">Add receiver</a></div>'}
<div class="card"><h2>Sent payments</h2><div class="tw"><table><tr><th>ID</th><th>To</th><th>Amount</th><th>Status</th><th>UTR</th><th>Time</th></tr>${rows || '<tr><td colspan=6 class="mu">Nothing sent yet</td></tr>'}</table></div></div>`);
  }

  const orders = Object.values(db.orders).filter(o => o.mid === m.id).map(live).sort((a, b) => b.created - a.created);
  const paid = orders.filter(o => o.status === 'paid');
  const sum = paid.reduce((s, o) => s + o.amount, 0);
  const rows = orders.slice(0, 100).map(o => `<tr><td><a href="/pay/${o.id}" style="color:var(--cy)">${o.id}</a></td><td>₹${o.amount.toFixed(2)}</td><td>${tag(o.status)}</td><td>${esc(o.ref)}</td><td>${esc(o.utr || '')}</td><td>${fmt(o.created)}</td>
<td>${o.status !== 'paid' ? `<form method="post" action="/dashboard/order/${o.id}/paid" style="display:inline"><button class="sm">Mark paid</button></form> <form method="post" action="/dashboard/order/${o.id}/failed" style="display:inline"><button class="sm red">Reject</button></form>` : ''}</td></tr>`).join('');
  return page('Dashboard', head + `<div class="grid"><div class="card stat"><b>₹${sum.toFixed(2)}</b>Received</div><div class="card stat"><b>${paid.length}</b>Paid</div><div class="card stat"><b>${orders.filter(o => o.status === 'pending' || o.status === 'submitted').length}</b>Open</div><div class="card stat"><b>${orders.length}</b>Total</div></div>
<form class="card" method="post" action="/dashboard/create"><h2>New payment link</h2><input name="amount" type="number" step="0.01" min="1" placeholder="Amount ₹" required><input name="ref" placeholder="Reference / customer note"><button>Create link</button></form>
<div class="card"><h2>Developer</h2><p class="mu">API key</p><code>${m.apiKey}</code><p class="mu">Webhook secret (HMAC-SHA256 in <code>x-flit-signature</code>)</p><code>${m.secret}</code>
<p class="mu">Create order:</p><code>POST ${BASE}/api/v1/orders<br>Authorization: Bearer API_KEY<br>{"amount":499,"ref":"INV-1","return_url":"https://..."}</code>
<p class="mu">Auto-confirm (Android SMS forwarder → POST with <code>message</code>):</p><code>${BASE}/hook/sms/${m.apiKey}</code></div>
<div class="card"><h2>Payments received</h2><div class="tw"><table><tr><th>ID</th><th>Amount</th><th>Status</th><th>Ref</th><th>UTR</th><th>Time</th><th></th></tr>${rows || '<tr><td colspan=7 class="mu">No payments yet</td></tr>'}</table></div></div>`);
}

function transferPage(t) {
  const r = db.receivers[t.rid] || {}, m = db.merchants[t.mid];
  const link = `upi://pay?pa=${encodeURIComponent(payeeOf(r))}&pn=${encodeURIComponent(t.rname)}&am=${t.amount.toFixed(2)}&cu=INR&tn=${encodeURIComponent(t.note || 'Transfer')}`;
  let inner;
  if (t.status === 'completed') inner = `<h2 style="color:#4ade80">✔ Marked as sent</h2><p class="mu">UTR: ${esc(t.utr || '-')}</p>`;
  else if (t.status === 'cancelled') inner = `<h2 style="color:#f87171">Cancelled</h2>`;
  else inner = `<div id="qr" style="background:#fff;padding:10px;display:inline-block;border-radius:10px"></div><p><a class="btn" href="${esc(link)}">Open UPI app to pay</a></p>
<p class="mu">On a phone tap the button. On a computer scan the QR with your UPI app. Enter your UPI PIN there to approve. Bank-account receivers work in most UPI apps; if yours rejects it, ask the receiver for a UPI ID.</p>
<form method="post" action="/dashboard/transfer/${t.id}/done"><input name="utr" pattern="\\d{12}" maxlength="12" placeholder="12-digit UTR (optional)"><button>I've paid</button></form>
<form method="post" action="/dashboard/transfer/${t.id}/cancel"><button class="red">Cancel</button></form>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script><script>new QRCode(document.getElementById('qr'),{text:${JSON.stringify(link)},width:220,height:220})</script>`;
  return page('Send money', `<div class="card" style="max-width:420px;margin:30px auto;text-align:center"><p class="mu">From ${esc(m.name)} to</p><h2>${esc(t.rname)}</h2><h1>₹${t.amount.toFixed(2)}</h1><p class="mu">${esc(t.note)}</p>${inner}<p><a href="/dashboard?tab=send" style="color:var(--cy)">← Back to dashboard</a></p></div>`);
}

function checkout(o) {
  const m = db.merchants[o.mid];
  const link = `upi://pay?pa=${encodeURIComponent(m.upi)}&pn=${encodeURIComponent(m.payee || m.name)}&am=${o.amount.toFixed(2)}&cu=INR&tn=${o.id}&tr=${o.id}`;
  let inner;
  if (o.status === 'paid') inner = `<h2 style="color:#4ade80">✔ Payment received</h2><p class="mu">UTR: ${esc(o.utr || '-')}</p>${o.ret ? `<a class="btn" href="${esc(o.ret)}">Continue</a>` : ''}`;
  else if (o.status === 'failed' || o.status === 'expired') inner = `<h2 style="color:#f87171">Payment ${o.status}</h2>`;
  else inner = `<div id="qr" style="background:#fff;padding:10px;display:inline-block;border-radius:10px"></div><p><a class="btn" href="${esc(link)}">Pay with UPI app</a></p>
<p class="mu">Or scan the QR with any UPI app. After paying, enter the 12-digit UTR:</p>
<form method="post" action="/pay/${o.id}"><input name="utr" pattern="\\d{12}" maxlength="12" placeholder="12-digit UTR / reference no." required><button>I've paid</button></form>
${o.status === 'submitted' ? '<p style="color:var(--ye)">UTR submitted. Waiting for confirmation…</p>' : ''}
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
<script>new QRCode(document.getElementById('qr'),{text:${JSON.stringify(link)},width:220,height:220});
setInterval(async()=>{try{const r=await fetch('/api/v1/status/${o.id}');const j=await r.json();if(j.status!=='${o.status}')location.reload()}catch(e){}},3000)</script>`;
  return page('Pay ' + m.name, `<div class="card" style="max-width:420px;margin:30px auto;text-align:center"><p class="mu">Pay to ${esc(m.payee || m.name)}</p><h1>₹${o.amount.toFixed(2)}</h1><p class="mu">${esc(o.ref)}</p>${inner}</div>`);
}

// ---------- router ----------
http.createServer(async (req, res) => {
  const u = new URL(req.url, BASE), p = u.pathname, M = req.method;
  try {
    if (M === 'GET' && p === '/manifest.webmanifest') return send(res, 200, JSON.stringify({ name: 'FlitPay', short_name: 'FlitPay', description: 'Free UPI payment gateway', start_url: '/', scope: '/', display: 'standalone', background_color: '#0B0F19', theme_color: '#0B0F19', icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any maskable' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any maskable' }] }), 'application/manifest+json');
    if (M === 'GET' && p === '/sw.js') return send(res, 200, "self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{});", 'application/javascript');
    if (M === 'GET' && /^\/icon-(192|512)\.png$/.test(p)) return send(res, 200, Buffer.from(ICONS[p.match(/\d+/)[0]], 'base64'), 'image/png', { 'cache-control': 'public,max-age=86400' });
    if (M === 'GET' && p === '/') return me(req) ? redirect(res, '/dashboard') : send(res, 200, home());
    if (M === 'GET' && (p === '/login' || p === '/register')) return me(req) ? redirect(res, '/dashboard') : send(res, 200, auth(p.slice(1)));
    if (M === 'POST' && p === '/register') {
      const b = await readBody(req), email = String(b.email || '').toLowerCase().trim();
      if (!email || !b.password || b.password.length < 6) return send(res, 400, auth('register', 'Invalid details'));
      if (Object.values(db.merchants).some(m => m.email === email)) return send(res, 400, auth('register', 'Email already registered'));
      const m = { id: rid('m_', 5), name: b.name || 'Merchant', email, pw: hash(b.password), upi: '', payee: b.name, webhook: '', apiKey: rid('flit_live_', 16), secret: rid('whsec_', 16) };
      db.merchants[m.id] = m; const sid = rid('', 16); db.sessions[sid] = m.id; save();
      return redirect(res, '/dashboard', { 'set-cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000` });
    }
    if (M === 'POST' && p === '/login') {
      const b = await readBody(req), m = Object.values(db.merchants).find(x => x.email === String(b.email || '').toLowerCase().trim());
      if (!m || !verify(b.password || '', m.pw)) return send(res, 401, auth('login', 'Wrong email or password'));
      const sid = rid('', 16); db.sessions[sid] = m.id; save();
      return redirect(res, '/dashboard', { 'set-cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000` });
    }
    if (p === '/logout') { delete db.sessions[cookies(req).sid]; save(); return redirect(res, '/', { 'set-cookie': 'sid=; Max-Age=0; Path=/' }); }

    // dashboard
    if (p.startsWith('/dashboard')) {
      const m = me(req); if (!m) return redirect(res, '/');
      if (M === 'GET' && p === '/dashboard') return send(res, 200, dashboard(m, u.searchParams.get('tab') || 'overview'));
      const b = M === 'POST' ? await readBody(req) : {};
      if (p === '/dashboard/settings' && M === 'POST') {
        m.upi = String(b.upi || '').trim(); m.payee = b.payee || m.name; m.webhook = b.webhook || '';
        const acct = String(b.acct || '').replace(/\s/g, '');
        m.bank = { holder: b.holder || '', name: b.bank || '', ifsc: String(b.ifsc || '').toUpperCase().trim(), acct: acct ? enc(acct) : ((m.bank && m.bank.acct) || '') };
        save(); return redirect(res, '/dashboard?tab=settings');
      }
      if (p === '/dashboard/receivers' && M === 'POST') {
        const ifsc = String(b.ifsc || '').toUpperCase().trim(), acct = String(b.acct || '').replace(/\s/g, ''), upi = String(b.upi || '').trim();
        const okUpi = /^[\w.\-]{2,}@[\w]{2,}$/.test(upi), okBank = /^\d{6,18}$/.test(acct) && /^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifsc);
        if (!b.name || (!okUpi && !okBank)) return send(res, 400, page('Error', '<div class="card" style="color:var(--ye)">Enter a name and a valid UPI ID, or a valid account number + IFSC. <a href="/dashboard?tab=receivers">Back</a></div>'));
        const r = { id: rid('rcv_', 5), mid: m.id, name: String(b.name).slice(0, 60), upi: okUpi ? upi : '', bank: b.bank || '', acct: okBank ? enc(acct) : '', ifsc: okBank ? ifsc : '' };
        db.receivers[r.id] = r; save(); return redirect(res, '/dashboard?tab=receivers');
      }
      let q = p.match(/^\/dashboard\/receivers\/(\w+)\/delete$/);
      if (q && M === 'POST') { const r = db.receivers[q[1]]; if (r && r.mid === m.id) { delete db.receivers[r.id]; save(); } return redirect(res, '/dashboard?tab=receivers'); }
      if (p === '/dashboard/send' && M === 'POST') {
        const r = db.receivers[b.rid], amt = parseFloat(b.amount);
        if (!r || r.mid !== m.id || !(amt >= 1)) return redirect(res, '/dashboard?tab=send');
        const t = { id: rid('trf_', 6), mid: m.id, rid: r.id, rname: r.name, amount: Math.round(amt * 100) / 100, note: String(b.note || '').slice(0, 80), status: 'initiated', created: Date.now() };
        db.transfers[t.id] = t; save(); return redirect(res, '/dashboard/transfer/' + t.id);
      }
      q = p.match(/^\/dashboard\/transfer\/(\w+)(?:\/(done|cancel))?$/);
      if (q) {
        const t = db.transfers[q[1]]; if (!t || t.mid !== m.id) return redirect(res, '/dashboard?tab=send');
        if (M === 'POST' && t.status === 'initiated') {
          if (q[2] === 'done') { t.status = 'completed'; if (/^\d{12}$/.test(b.utr || '')) t.utr = b.utr; } else if (q[2] === 'cancel') t.status = 'cancelled';
          save(); return redirect(res, '/dashboard?tab=send');
        }
        return send(res, 200, transferPage(t));
      }
      if (p === '/dashboard/create') {
        if (!m.upi) return send(res, 400, page('Error', '<div class="card">Set your UPI ID in Settings first. <a href="/dashboard">Back</a></div>'));
        const amt = parseFloat(b.amount); if (!(amt >= 1)) return redirect(res, '/dashboard');
        return redirect(res, '/pay/' + newOrder(m, amt, b.ref).id);
      }
      const r = p.match(/^\/dashboard\/order\/(\w+)\/(paid|failed)$/);
      if (r && M === 'POST') { const o = db.orders[r[1]]; if (o && o.mid === m.id) setStatus(o, r[2]); return redirect(res, '/dashboard'); }
    }

    // customer checkout
    let r = p.match(/^\/pay\/(\w+)$/);
    if (r) {
      const o = db.orders[r[1]]; if (!o) return send(res, 404, page('Not found', '<div class="card">Order not found</div>'));
      live(o);
      if (M === 'POST') {
        const b = await readBody(req);
        if (/^\d{12}$/.test(b.utr || '') && o.status === 'pending') { o.status = 'submitted'; o.utr = b.utr; save(); }
        return redirect(res, '/pay/' + o.id);
      }
      return send(res, 200, checkout(o));
    }
    r = p.match(/^\/api\/v1\/status\/(\w+)$/);
    if (r) { const o = db.orders[r[1]]; return o ? json(res, 200, { status: live(o).status }) : json(res, 404, { error: 'not_found' }); }

    // merchant API
    if (p === '/api/v1/orders' && M === 'POST') {
      const m = byKey(req); if (!m) return json(res, 401, { error: 'invalid_api_key' });
      if (!m.upi) return json(res, 400, { error: 'set_upi_id_in_dashboard' });
      const b = await readBody(req), amt = parseFloat(b.amount);
      if (!(amt >= 1)) return json(res, 400, { error: 'invalid_amount' });
      const o = newOrder(m, amt, b.ref, b.return_url);
      return json(res, 201, { order_id: o.id, status: o.status, checkout_url: `${BASE}/pay/${o.id}` });
    }
    r = p.match(/^\/api\/v1\/orders\/(\w+)$/);
    if (r && M === 'GET') {
      const m = byKey(req); if (!m) return json(res, 401, { error: 'invalid_api_key' });
      const o = db.orders[r[1]]; if (!o || o.mid !== m.id) return json(res, 404, { error: 'not_found' });
      live(o); return json(res, 200, { order_id: o.id, amount: o.amount, status: o.status, ref: o.ref, utr: o.utr || null });
    }

    // SMS auto-confirm: forward bank credit SMS here (e.g. from an Android SMS forwarder app)
    r = p.match(/^\/hook\/sms\/([\w]+)$/);
    if (r && M === 'POST') {
      const m = Object.values(db.merchants).find(x => x.apiKey === r[1]); if (!m) return json(res, 401, { error: 'invalid_key' });
      const b = await readBody(req), msg = String(b.message || b.text || b.body || '');
      if (!/credit|received/i.test(msg)) return json(res, 200, { matched: false, reason: 'not_a_credit' });
      const am = msg.match(/(?:rs\.?|inr|₹)\s*([\d,]+(?:\.\d+)?)/i); if (!am) return json(res, 200, { matched: false });
      const amt = parseFloat(am[1].replace(/,/g, '')), utr = (msg.match(/\b\d{12}\b/) || [])[0];
      const cand = Object.values(db.orders).filter(o => o.mid === m.id && (o.status === 'pending' || o.status === 'submitted') && o.amount === amt && (!utr || !o.utr || o.utr === utr) && Date.now() < o.created + EXPIRY_MIN * 60000).sort((a, b) => (b.utr === utr) - (a.utr === utr) || a.created - b.created)[0];
      if (!cand) return json(res, 200, { matched: false });
      setStatus(cand, 'paid', utr || cand.utr); return json(res, 200, { matched: true, order_id: cand.id });
    }
    send(res, 404, page('404', '<div class="card">Not found</div>'));
  } catch (e) { console.error(e); send(res, 500, 'Server error', 'text/plain'); }
}).listen(PORT, () => console.log('FlitPay running at ' + BASE));
