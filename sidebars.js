module.exports = {
  docs: [
    {
      type: 'category',
      label: 'Triage',
      items: [
        'triage/triage-overview',
        'triage/triage-setup',
        'triage/triage-troubleshooting',
        'triage/triage-examples',
      ],
    },
    {
      type: 'category',
      label: 'Spring Boot',
      link: { type: 'generated-index', slug: '/spring-boot/' },
      items: [
      'spring-boot/spring-boot-csrf',
      'spring-boot/spring-boot-hardcoded-credentails',
       'spring-boot/spring-boot-hardcoded-secrets',
       'spring-boot/spring-boot-sql-injection',
       'spring-boot/spring-boot-path-traversal',
      ],
    },
    {
        type: 'category',
        label: 'Asp-net-core',
        link: { type: 'generated-index', slug: '/asp-net-core/' },
        items: [
          'Asp-net-core/sql-injection-aspnetcore',
          'Asp-net-core/xxe-aspnetcore',
          'Asp-net-core/path-traversal-aspnetcore',
          'Asp-net-core/xss-aspnetcore',
          'Asp-net-core/ssrf-aspnetcore',
          'Asp-net-core/csrf-aspnetcore',
          'Asp-net-core/insecure-deserialization-aspnetcore',
        ],
    },
    {
        type: 'category',
        label: 'django',
        link: { type: 'generated-index', slug: '/django/' },
        items: [
          'django/django-csrf',
          'django/django-ssrf',
          'django/django-hardcoded-secrets',
          'django/django-insecure-deserialization',
          'django/django-path-traversal',
          'django/django-sql-injection',
          'django/django-ssrf',
          'django/django-xss',
          'django/django-xxe',
        ],
    },
    {
        type: 'category',
        label: 'Express',
        link: { type: 'generated-index', slug: '/express/' },
        items:[
        'Express/express-csrf',
        'Express/express-hardcoded-secrets',
        'Express/express-insecure-deserialization',
        'Express/express-path-traversal',
        'Express/express-sql-injection',
        'Express/express-ssrf',
        'Express/express-xss',
        'Express/express-xxe'
        ],
    },
  ],
};
