import React from 'react';

export default function TriageCard({ title, description, link }) {
  return (
    <div className="rounded-2xl border p-4 shadow-sm hover:shadow-md transition">
      <h3 className="text-lg font-semibold mb-2">{title}</h3>
      <p className="text-sm text-gray-600 mb-3">{description}</p>
      <a href={link} className="text-blue-600 hover:underline">View Details →</a>
    </div>
  );
}