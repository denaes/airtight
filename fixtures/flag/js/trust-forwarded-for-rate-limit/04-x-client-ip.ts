const limiter = rateLimit({ keyGenerator: (req) => req.header('X-Client-IP') });
