import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import mammoth from 'mammoth';
import { extractText } from 'unpdf';

export const UPLOADS_DIR = path.resolve(process.cwd(), 'uploads');

export function ensureUploadsDir(): void {
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
}

export function resolveSafeUploadPath(storageFilename: string): string {
  const safeBase = path.basename(storageFilename);
  const resolved = path.resolve(UPLOADS_DIR, safeBase);
  if (!resolved.startsWith(UPLOADS_DIR + path.sep)) {
    throw new Error('Invalid file storage path.');
  }
  return resolved;
}

export function saveUploadedFile(buffer: Buffer, fileType: 'pdf' | 'docx' | 'txt'): string {
  ensureUploadsDir();
  const storageFilename = `${crypto.randomUUID()}.${fileType}`;
  const fullPath = resolveSafeUploadPath(storageFilename);
  fs.writeFileSync(fullPath, buffer);
  return storageFilename;
}

export function sanitizeOriginalFilename(name: string): string {
  return name.replace(/[^a-zA-Z0-9._\-\s]/g, '').trim().slice(0, 140) || 'document.txt';
}

export async function extractTextFromBuffer(
  buffer: Buffer,
  fileType: 'pdf' | 'docx' | 'txt'
): Promise<string> {
  if (fileType === 'txt') {
    return buffer.toString('utf8').replace(/\0/g, '').trim();
  }

  if (fileType === 'docx') {
    const result = await mammoth.extractRawText({ buffer });
    return (result.value || '').replace(/\0/g, '').trim();
  }

  if (fileType === 'pdf') {
    const uint8 = new Uint8Array(buffer);
    const result = await extractText(uint8, { mergePages: true });
    const text = Array.isArray(result.text) ? result.text.join('\n\n') : String(result.text || '');
    return text.replace(/\0/g, '').trim();
  }

  throw new Error('Unsupported file type. Upload PDF, DOCX, or TXT files.');
}

export function chunkDocumentText(text: string, maxChars = 780, overlap = 120): string[] {
  const cleaned = text.replace(/\r\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  if (!cleaned) return [];

  const paragraphs = cleaned.split(/\n{2,}/);
  const chunks: string[] = [];
  let current = '';

  for (const para of paragraphs) {
    const trimmed = para.trim();
    if (!trimmed) continue;

    if (trimmed.length > maxChars) {
      if (current) {
        chunks.push(current.trim());
        current = '';
      }
      let start = 0;
      while (start < trimmed.length) {
        const end = Math.min(start + maxChars, trimmed.length);
        chunks.push(trimmed.slice(start, end).trim());
        if (end >= trimmed.length) break;
        start = Math.max(start + 1, end - overlap);
      }
      continue;
    }

    if ((current + '\n\n' + trimmed).length > maxChars && current) {
      chunks.push(current.trim());
      const tail = current.slice(Math.max(0, current.length - overlap));
      current = `${tail}\n\n${trimmed}`;
    } else {
      current = current ? `${current}\n\n${trimmed}` : trimmed;
    }
  }

  if (current.trim()) {
    chunks.push(current.trim());
  }

  return chunks;
}

export function computeLexicalScore(query: string, text: string): number {
  const tokenize = (s: string) =>
    s
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 2 && !STOP_WORDS.has(w));

  const qTokens = tokenize(query);
  if (qTokens.length === 0) return 0;

  const tTokens = tokenize(text);
  const tSet = new Set(tTokens);
  let hits = 0;
  for (const q of qTokens) {
    if (tSet.has(q)) hits += 1;
    else {
      // Partial prefix match for stemmed words like "benefits"/"benefit"
      for (const t of tSet) {
        if (t.length >= 4 && q.length >= 4 && (t.startsWith(q.slice(0, 4)) || q.startsWith(t.slice(0, 4)))) {
          hits += 0.6;
          break;
        }
      }
    }
  }
  return Math.min(0.99, hits / qTokens.length);
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'that', 'this', 'with', 'are', 'from', 'what', 'how', 'can', 'about', 'does', 'have', 'has', 'will', 'your', 'our', 'you', 'who', 'where', 'when', 'why', 'please', 'tell', 'show', 'give', 'into', 'their', 'they', 'was', 'were', 'been', 'being',
]);
