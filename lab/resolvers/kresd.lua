-- Knot Resolver 5.7.2 for lab/resolvers-lab.sh (127.0.0.72): forwarding, no DNSSEC
-- validation (the simulated zone is unsigned), serve_stale module loaded.
net.listen('127.0.0.72', 53, { kind = 'dns' })
trust_anchors.remove('.')
modules.load('serve_stale < cache')
policy.add(policy.suffix(policy.FORWARD({'127.0.0.41'}), {todname('stale.corp.example.')}))
policy.add(policy.suffix(policy.FORWARD({'127.0.0.42', '127.0.0.43'}), {todname('pool.corp.example.'), todname('same.corp.example.')}))
policy.add(policy.all(policy.FORWARD({'127.0.0.40'})))
