const limiter = rateLimit({
  windowMs: 60_000,
  keyGenerator: (req) => req.headers['x-forwarded-for'] || req.ip,
});
