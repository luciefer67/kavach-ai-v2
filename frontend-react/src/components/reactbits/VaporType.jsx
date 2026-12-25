import React, { useEffect, useState } from 'react';

/**
 * Vapor Type (inspired by React Bits Pro @reactbits-starter/vapor-type-tw):
 * Words condense smoothly out of soft vapor blur, hold clearly in focus,
 * and drift upward into vapor before revealing the next phrase.
 * Respects prefers-reduced-motion.
 */
export default function VaporType({
  phrases = [
    'Stop breaches at the network edge.',
    'Signal real attacks in milliseconds.',
    'Explain every verdict with Captum XAI.',
    'Trap adversaries in live decoys.',
  ],
  holdMs = 3000,
  transitionMs = 680,
  className = '',
}) {
  const [index, setIndex] = useState(0);
  const [phase, setPhase] = useState('in'); // 'in' | 'out'

  useEffect(() => {
    if (!phrases || phrases.length <= 1) return undefined;

    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reduced) return undefined;

    let outTimer;
    let nextTimer;

    const schedule = () => {
      outTimer = setTimeout(() => {
        setPhase('out');
        nextTimer = setTimeout(() => {
          setIndex((prev) => (prev + 1) % phrases.length);
          setPhase('in');
        }, transitionMs);
      }, holdMs);
    };

    schedule();
    return () => {
      clearTimeout(outTimer);
      clearTimeout(nextTimer);
    };
  }, [index, phrases, holdMs, transitionMs]);

  const activeText = phrases[index] || '';
  const words = activeText.split(' ');

  return (
    <span
      className={`rb-vapor-wrap ${phase === 'out' ? 'rb-vapor-out' : 'rb-vapor-in'} ${className}`.trim()}
      aria-live="polite"
    >
      {words.map((word, idx) => (
        <span
          key={`${index}-${idx}-${word}`}
          className="rb-vapor-word"
          style={{ '--word-delay': `${idx * 55}ms` }}
        >
          {word}
        </span>
      ))}
    </span>
  );
}
