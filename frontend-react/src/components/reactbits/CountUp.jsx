import React, { useEffect, useRef, useState } from 'react';

/**
 * React Bits CountUp:
 * Smooth numeric tween with tabular-nums formatting.
 */
export default function CountUp({
  to = 0,
  decimals = 0,
  prefix = '',
  suffix = '',
  duration = 550,
  className = '',
}) {
  const numericTarget = Number.isFinite(Number(to)) ? Number(to) : 0;
  const [value, setValue] = useState(numericTarget);
  const prevRef = useRef(numericTarget);

  useEffect(() => {
    const startVal = prevRef.current;
    const endVal = numericTarget;
    prevRef.current = endVal;

    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reduced || startVal === endVal) {
      setValue(endVal);
      return;
    }

    let rafId;
    const startTime = performance.now();

    const step = (now) => {
      const progress = Math.min((now - startTime) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setValue(startVal + (endVal - startVal) * eased);
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        setValue(endVal);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [numericTarget, duration]);

  const formatted =
    decimals > 0
      ? value.toFixed(decimals)
      : Math.round(value).toLocaleString();

  return (
    <span className={`rb-countup ${className}`.trim()}>
      {prefix}
      {formatted}
      {suffix}
    </span>
  );
}
