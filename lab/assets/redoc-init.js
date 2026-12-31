Redoc.init('/openapi.json', {
  hideDownloadButton: false,
  expandResponses: '200',
  theme: { colors: { primary: { main: '#3949ab' } } }
}, document.getElementById('redoc'));
