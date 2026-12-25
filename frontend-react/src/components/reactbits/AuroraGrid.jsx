import React from 'react';

/**
 * React Bits inspired AuroraGrid background:
 * Subtle ambient mesh gradient + crisp tactical dot grid.
 * Respects prefers-reduced-motion automatically via CSS.
 */
export default function AuroraGrid({ ghostMode = false }) {
  return (
    <div
      className={`rb-aurora-bg ${ghostMode ? 'rb-aurora-ghost' : ''}`}
      aria-hidden="true"
    >
      <div className="rb-aurora-blob rb-aurora-blob-1" />
      <div className="rb-aurora-blob rb-aurora-blob-2" />
      <div className="rb-aurora-blob rb-aurora-blob-3" />
      <div className="rb-dot-grid" />
    </div>
  );
}
