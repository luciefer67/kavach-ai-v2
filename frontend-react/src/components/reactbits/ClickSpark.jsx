import React, { useEffect, useRef } from 'react';

/**
 * React Bits ClickSpark:
 * Lightweight radial micro-spark feedback on interactive clicks.
 * Automatically disabled when prefers-reduced-motion is enabled.
 */
export default function ClickSpark({
  children,
  sparkColor = '#38bdf8',
  sparkSize = 9,
  sparkRadius = 18,
  sparkCount = 8,
  duration = 360,
}) {
  const canvasRef = useRef(null);
  const sparksRef = useRef([]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    window.addEventListener('resize', resize);

    let rafId;
    const render = (now) => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      sparksRef.current = sparksRef.current.filter((spark) => {
        const elapsed = now - spark.startTime;
        if (elapsed >= duration) return false;
        const t = elapsed / duration;
        const eased = t * (2 - t);
        const dist = eased * sparkRadius;
        const len = sparkSize * (1 - eased);
        const x1 = spark.x + dist * Math.cos(spark.angle);
        const y1 = spark.y + dist * Math.sin(spark.angle);
        const x2 = spark.x + (dist + len) * Math.cos(spark.angle);
        const y2 = spark.y + (dist + len) * Math.sin(spark.angle);

        ctx.strokeStyle = sparkColor;
        ctx.globalAlpha = 1 - eased;
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.stroke();
        return true;
      });
      ctx.globalAlpha = 1;
      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
    };
  }, [sparkColor, sparkSize, sparkRadius, duration]);

  const handlePointerDown = (e) => {
    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduced) return;

    const interactive = e.target?.closest?.('button, a, [role="button"]');
    if (!interactive) return;

    const now = performance.now();
    for (let i = 0; i < sparkCount; i += 1) {
      sparksRef.current.push({
        x: e.clientX,
        y: e.clientY,
        angle: (2 * Math.PI * i) / sparkCount,
        startTime: now,
      });
    }
  };

  return (
    <div onPointerDown={handlePointerDown} className="rb-click-spark-root">
      <canvas ref={canvasRef} className="rb-click-spark-canvas" aria-hidden="true" />
      {children}
    </div>
  );
}
