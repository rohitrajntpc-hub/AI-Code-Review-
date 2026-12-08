function Preview(req) {
  return <div dangerouslySetInnerHTML={{ __html: req.query.preview }} />; // EXPECT: JS-DOM-XSS
}
