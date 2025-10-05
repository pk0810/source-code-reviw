import React from 'react';
import ComponentCreator from '@docusaurus/ComponentCreator';

export default [
  {
    path: '/__docusaurus/debug',
    component: ComponentCreator('/__docusaurus/debug', '5ff'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/config',
    component: ComponentCreator('/__docusaurus/debug/config', '5ba'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/content',
    component: ComponentCreator('/__docusaurus/debug/content', 'a2b'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/globalData',
    component: ComponentCreator('/__docusaurus/debug/globalData', 'c3c'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/metadata',
    component: ComponentCreator('/__docusaurus/debug/metadata', '156'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/registry',
    component: ComponentCreator('/__docusaurus/debug/registry', '88c'),
    exact: true
  },
  {
    path: '/__docusaurus/debug/routes',
    component: ComponentCreator('/__docusaurus/debug/routes', '000'),
    exact: true
  },
  {
    path: '/search',
    component: ComponentCreator('/search', '822'),
    exact: true
  },
  {
    path: '/triage',
    component: ComponentCreator('/triage', '4e3'),
    exact: true
  },
  {
    path: '/docs',
    component: ComponentCreator('/docs', 'c6e'),
    routes: [
      {
        path: '/docs',
        component: ComponentCreator('/docs', '782'),
        routes: [
          {
            path: '/docs/tags',
            component: ComponentCreator('/docs/tags', 'fce'),
            exact: true
          },
          {
            path: '/docs/tags/aspnetcore',
            component: ComponentCreator('/docs/tags/aspnetcore', '112'),
            exact: true
          },
          {
            path: '/docs/tags/credentials',
            component: ComponentCreator('/docs/tags/credentials', '259'),
            exact: true
          },
          {
            path: '/docs/tags/csrf',
            component: ComponentCreator('/docs/tags/csrf', 'c99'),
            exact: true
          },
          {
            path: '/docs/tags/database',
            component: ComponentCreator('/docs/tags/database', '7e1'),
            exact: true
          },
          {
            path: '/docs/tags/django',
            component: ComponentCreator('/docs/tags/django', 'd92'),
            exact: true
          },
          {
            path: '/docs/tags/express',
            component: ComponentCreator('/docs/tags/express', '80e'),
            exact: true
          },
          {
            path: '/docs/tags/file',
            component: ComponentCreator('/docs/tags/file', 'bb4'),
            exact: true
          },
          {
            path: '/docs/tags/hardcoded-secrets',
            component: ComponentCreator('/docs/tags/hardcoded-secrets', '654'),
            exact: true
          },
          {
            path: '/docs/tags/insecure-deserialization',
            component: ComponentCreator('/docs/tags/insecure-deserialization', 'd1b'),
            exact: true
          },
          {
            path: '/docs/tags/path-traversal',
            component: ComponentCreator('/docs/tags/path-traversal', '647'),
            exact: true
          },
          {
            path: '/docs/tags/secrets',
            component: ComponentCreator('/docs/tags/secrets', 'f7e'),
            exact: true
          },
          {
            path: '/docs/tags/security',
            component: ComponentCreator('/docs/tags/security', '056'),
            exact: true
          },
          {
            path: '/docs/tags/sensitive-data',
            component: ComponentCreator('/docs/tags/sensitive-data', 'c91'),
            exact: true
          },
          {
            path: '/docs/tags/spring-boot',
            component: ComponentCreator('/docs/tags/spring-boot', '728'),
            exact: true
          },
          {
            path: '/docs/tags/sql-injection',
            component: ComponentCreator('/docs/tags/sql-injection', '28c'),
            exact: true
          },
          {
            path: '/docs/tags/ssrf',
            component: ComponentCreator('/docs/tags/ssrf', '7f3'),
            exact: true
          },
          {
            path: '/docs/tags/vulnerability',
            component: ComponentCreator('/docs/tags/vulnerability', 'c1c'),
            exact: true
          },
          {
            path: '/docs/tags/web',
            component: ComponentCreator('/docs/tags/web', '989'),
            exact: true
          },
          {
            path: '/docs/tags/xss',
            component: ComponentCreator('/docs/tags/xss', '128'),
            exact: true
          },
          {
            path: '/docs/tags/xxe',
            component: ComponentCreator('/docs/tags/xxe', '9fc'),
            exact: true
          },
          {
            path: '/docs',
            component: ComponentCreator('/docs', '78d'),
            routes: [
              {
                path: '/docs/asp-net-core/',
                component: ComponentCreator('/docs/asp-net-core/', '2f9'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/csrf-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/csrf-aspnetcore', 'b19'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/insecure-deserialization-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/insecure-deserialization-aspnetcore', 'bbf'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/path-traversal-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/path-traversal-aspnetcore', '981'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/sql-injection-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/sql-injection-aspnetcore', '326'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/ssrf-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/ssrf-aspnetcore', 'aaf'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/xss-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/xss-aspnetcore', '3d7'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Asp-net-core/xxe-aspnetcore',
                component: ComponentCreator('/docs/Asp-net-core/xxe-aspnetcore', '28d'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/',
                component: ComponentCreator('/docs/django/', 'a1c'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-csrf',
                component: ComponentCreator('/docs/django/django-csrf', 'eb4'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-hardcoded-secrets',
                component: ComponentCreator('/docs/django/django-hardcoded-secrets', '865'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-insecure-deserialization',
                component: ComponentCreator('/docs/django/django-insecure-deserialization', '600'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-path-traversal',
                component: ComponentCreator('/docs/django/django-path-traversal', '566'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-sql-injection',
                component: ComponentCreator('/docs/django/django-sql-injection', 'aac'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-ssrf',
                component: ComponentCreator('/docs/django/django-ssrf', '893'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-xss',
                component: ComponentCreator('/docs/django/django-xss', 'a18'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/django/django-xxe',
                component: ComponentCreator('/docs/django/django-xxe', '961'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/express/',
                component: ComponentCreator('/docs/express/', '006'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-csrf',
                component: ComponentCreator('/docs/Express/express-csrf', '5cc'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-hardcoded-secrets',
                component: ComponentCreator('/docs/Express/express-hardcoded-secrets', 'f4f'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-insecure-deserialization',
                component: ComponentCreator('/docs/Express/express-insecure-deserialization', '7c5'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-path-traversal',
                component: ComponentCreator('/docs/Express/express-path-traversal', '5fa'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-sql-injection',
                component: ComponentCreator('/docs/Express/express-sql-injection', '790'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-ssrf',
                component: ComponentCreator('/docs/Express/express-ssrf', 'c30'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-xss',
                component: ComponentCreator('/docs/Express/express-xss', '355'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/Express/express-xxe',
                component: ComponentCreator('/docs/Express/express-xxe', '9ad'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/',
                component: ComponentCreator('/docs/spring-boot/', 'b2c'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/spring-boot-csrf',
                component: ComponentCreator('/docs/spring-boot/spring-boot-csrf', '272'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/spring-boot-hardcoded-credentails',
                component: ComponentCreator('/docs/spring-boot/spring-boot-hardcoded-credentails', 'a44'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/spring-boot-hardcoded-secrets',
                component: ComponentCreator('/docs/spring-boot/spring-boot-hardcoded-secrets', '3d7'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/spring-boot-path-traversal',
                component: ComponentCreator('/docs/spring-boot/spring-boot-path-traversal', '808'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/spring-boot/spring-boot-sql-injection',
                component: ComponentCreator('/docs/spring-boot/spring-boot-sql-injection', '040'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/triage/',
                component: ComponentCreator('/docs/triage/', '236'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/triage/triage-examples',
                component: ComponentCreator('/docs/triage/triage-examples', 'ae5'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/triage/triage-setup',
                component: ComponentCreator('/docs/triage/triage-setup', 'f88'),
                exact: true,
                sidebar: "docs"
              },
              {
                path: '/docs/triage/triage-troubleshooting',
                component: ComponentCreator('/docs/triage/triage-troubleshooting', '379'),
                exact: true,
                sidebar: "docs"
              }
            ]
          }
        ]
      }
    ]
  },
  {
    path: '/',
    component: ComponentCreator('/', '2e1'),
    exact: true
  },
  {
    path: '*',
    component: ComponentCreator('*'),
  },
];
