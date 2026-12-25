import React from 'react';

/**
 * React Bits ShinyText:
 * Subtle metallic sheen animation for high-priority status labels.
 */
export default function ShinyText({ children, className = '', disabled = false }) {
  return (
    <span className={`rb-shiny-text ${disabled ? 'rb-shiny-disabled' : ''} ${className}`.trim()}>
      {children}
    </span>
  );
}
