import React from 'react';
import Layout from '@theme/Layout';
import TriageCard from '../components/TriageCard';

export default function TriagePage() {
  const triageItems = [
    {
      title: 'Setup Guide',
      description: 'Run the triage docs locally using npm.',
      link: '/docs/triage/triage-setup',
    },
    {
      title: 'Troubleshooting',
      description: 'Fix common local setup and config issues.',
      link: '/docs/triage/triage-troubleshooting',
    },
    {
      title: 'AppSec Examples',
      description: 'Real-world triage examples for code and DAST findings.',
      link: '/docs/triage/triage-examples',
    },
  ];

  return (
    <Layout title="AppSec Triage">
      <main className="container mx-auto py-10">
        <h1 className="text-3xl font-bold mb-8">AppSec Triage Documentation</h1>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {triageItems.map((item, idx) => (
            <TriageCard key={idx} {...item} />
          ))}
        </div>
      </main>
    </Layout>
  );
}
