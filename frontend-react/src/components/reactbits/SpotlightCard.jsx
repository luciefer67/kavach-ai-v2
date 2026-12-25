import React, { useRef } from 'react';

/**
 * React Bits SpotlightCard:
 * Mouse-tracking radial spotlight glow on surface cards.
 */
export default function SpotlightCard({
  children,
  className = '',
  spotlightColor = 'rgba(56, 189, 248, 0.14)',
  id,
  as: Tag = 'div',
  ...rest
}) {
  const cardRef = useRef(null);

  const handleMouseMove = (e) => {
    const el = cardRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--mouse-x', `${e.clientX - rect.left}px`);
    el.style.setProperty('--mouse-y', `${e.clientY - rect.top}px`);
    el.style.setProperty('--spotlight-color', spotlightColor);
  };

  return (
    <Tag
      ref={cardRef}
      id={id}
      onMouseMove={handleMouseMove}
      className={`rb-spotlight-card ${className}`.trim()}
      {...rest}
    >
      {children}
    </Tag>
  );
}
