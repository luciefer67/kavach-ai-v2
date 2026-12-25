import React from 'react';
import { ArrowRight } from 'lucide-react';
import VaporType from './VaporType.jsx';

/**
 * Hero 48:
 * Monumental edge-to-edge wordmark filled with a slowly panning dark-crimson & platinum
 * architectural light photograph, paired with Vapor Type executive headlines.
 */
export default function Hero48({
  wordmark = 'KAVACH',
  imageUrl = '/hero-pan-texture.png',
  vaporPhrases = [
    'Stop breaches at wire speed.',
    'Expose hidden lateral movement.',
    'Respond autonomously across every node.',
  ],
  subtitle = 'AI-native network detection, explainable threat intelligence, and autonomous deception built for modern security operations.',
  ctaLabel = 'Launch SOC Console',
  onCtaClick,
}) {
  return (
    <div className="hero48-wrap">
      <h1
        className="hero48-wordmark"
        style={{ backgroundImage: `url('${imageUrl}')` }}
      >
        {wordmark}
      </h1>

      <div className="hero48-vapor-line">
        <VaporType phrases={vaporPhrases} holdMs={3200} />
      </div>

      <p className="hero48-subtitle">{subtitle}</p>

      <div className="hero48-cta-wrap">
        <button type="button" className="btn-enterprise btn-enterprise-red" onClick={onCtaClick}>
          <span>{ctaLabel}</span>
          <ArrowRight size={17} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
