import React from 'react';

/**
 * React Bits FloatingDock:
 * Accessible bottom floating quick-navigation dock with smooth hover lift
 * and 44px minimum touch targets.
 */
export default function FloatingDock({ items = [], activeSection = '' }) {
  return (
    <nav className="rb-dock-wrap" aria-label="Section quick navigation">
      <div className="rb-dock">
        {items.map((item) => {
          const Icon = item.icon;
          const isActive = activeSection === item.id;
          return (
            <a
              key={item.id}
              href={`#${item.id}`}
              className={`rb-dock-item ${isActive ? 'active' : ''}`}
              aria-label={item.label}
              title={item.label}
            >
              <Icon size={18} strokeWidth={2} aria-hidden="true" />
              <span className="rb-dock-label">{item.label}</span>
            </a>
          );
        })}
      </div>
    </nav>
  );
}
