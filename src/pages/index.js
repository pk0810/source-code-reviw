import React from 'react';
import Layout from '@theme/Layout';
import Link from '@docusaurus/Link';

export default function Home() {
  // Only other frameworks as landing page links
  const otherFrameworks = [
    { name: 'Spring Boot', link: '/docs/spring-boot/' },
    { name: 'Express.js', link: '/docs/express/' },
    { name: 'Django', link: '/docs/django/' },
    { name: 'ASP.NET Core', link: '/docs/asp-net-core/' },
  ];

  return (
    <Layout title="Internal AppSec Triage Docs">
      <main className="container mx-auto py-10">
        <h1 className="text-3xl font-bold mb-6">Internal AppSec Triage Docs</h1>
        <p className="mb-8 text-gray-700">
          Click a framework below to view its triage documentation.
        </p>

        {/* Framework Links */}
        <div>
          <ul className="list-disc list-inside space-y-2">
            {otherFrameworks.map((fw, idx) => (
              <li key={idx}>
                <Link className="text-blue-600 hover:underline" to={fw.link}>
                  {fw.name}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </main>
    </Layout>
  );
}