import React, { useEffect, useState } from 'react';

const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%@';

/**
 * React Bits DecryptedText:
 * Smooth character-scramble reveal on mount or when text changes.
 * Honors prefers-reduced-motion by showing final text immediately.
 */
export default function DecryptedText({
  text,
  speed = 28,
  className = '',
  triggerKey,
}) {
  const [display, setDisplay] = useState(text);

  useEffect(() => {
    if (!text) {
      setDisplay('');
      return;
    }
    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reduced) {
      setDisplay(text);
      return;
    }

    let frame = 0;
    const totalFrames = Math.min(Math.max(text.length, 8), 22);
    const interval = setInterval(() => {
      frame += 1;
      const revealedCount = Math.floor((frame / totalFrames) * text.length);
      const next = text
        .split('')
        .map((ch, idx) => {
          if (ch === ' ' || ch === ':' || ch === '/' || ch === '-' || idx < revealedCount) {
            return ch;
          }
          return GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
        })
        .join('');
      setDisplay(next);
      if (frame >= totalFrames) {
        clearInterval(interval);
        setDisplay(text);
      }
    }, speed);

    return () => clearInterval(interval);
  }, [text, speed, triggerKey]);

  return <span className={`rb-decrypted-text ${className}`.trim()}>{display}</span>;
}
