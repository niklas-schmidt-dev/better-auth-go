# Benchmark

Compares the capacity of this server with that of Better Auth on Node.js and Bun.
Both have the same configuration, database, users and requests.

Measured on 2026-12-26 with Better Auth 1.7.32, Go 1.27.5, Node.js 26.14.0, Bun
1.3.13 and PostgreSQL 18, on an AMD Ryzen 9 5900X.

## Requests per second

On **one core**. "Go to Node.js" is how many times as many requests Go answers.

| Request | Go | Node.js | Bun | Go to Node.js | Go to Bun |
|---|--:|--:|--:|--:|--:|
| Page of the application, session in the cookie cache | 31,690 | 3,964 | 5,758 | 8.0 | 5.5 |
| Page of the application, session in the database | 21,684 | 2,471 | 2,762 | 8.8 | 7.9 |
| `/get-session` | 17,652 | 1,276 | 1,580 | 13.8 | 11.2 |
| `/organization/get-full-organization`, 10 members | 5,382 | 557 | 658 | 9.7 | 8.2 |
| `/update-user` | 11,022 | 858 | 1,111 | 12.8 | 9.9 |
| `/ok`, which does nothing | 50,159 | 3,164 | 5,657 | 15.9 | 8.9 |
| `/sign-in/email` | 17.8 | 12.5 | 19.8 | 1.4 | 0.9 |
| `/sign-up/email` | 18.1 | 12.5 | 19.9 | 1.4 | 0.9 |

On **four cores**. Node.js runs four processes with `node:cluster`, since one
process uses little more than one core.

| Request | Go | Node.js, 4 processes | Go to Node.js |
|---|--:|--:|--:|
| Page of the application, session in the cookie cache | 107,588 | 14,129 | 7.6 |
| Page of the application, session in the database | 68,079 | 8,017 | 8.5 |
| `/get-session` | 57,274 | 3,950 | 14.5 |
| `/organization/get-full-organization`, 10 members | 16,931 | 1,767 | 9.6 |
| `/update-user` | 32,829 | 2,696 | 12.2 |
| `/ok`, which does nothing | 173,162 | 8,391 | 20.6 |
| `/sign-in/email` | 59.4 | 45.1 | 1.3 |
| `/sign-up/email` | 59.1 | 45.0 | 1.3 |

Each number is the median of three rounds. The rounds of one number are at most 13%
apart, and 28 of the 48 less than 5%.

## Response times

Four cores, with the same number of requests for each server: half of what one
Node.js process can answer.

| Request | Load | | Go | Node.js | Node.js, 4 processes |
|---|--:|---|--:|--:|--:|
| Page of the application, session in the database | 1,397/s | median | 0.18 ms | 0.67 ms | 0.70 ms |
| | | 99th percentile | 0.28 ms | 2.50 ms | 2.54 ms |
| `/get-session` | 729/s | median | 0.20 ms | 0.90 ms | 1.13 ms |
| | | 99th percentile | 0.29 ms | 4.35 ms | 3.68 ms |

If there is only one core, the 99th percentile of Node.js is about 30 ms for these
requests and that of Go 0.7 ms. The compiler and the garbage collector of Node.js
then have to share the core with the requests.

## Start and memory

| | Go | Node.js | Bun |
|---|--:|--:|--:|
| From the start of the process to the first answer | 16 ms | 414 ms | 297 ms |
| Memory after the start | 16 MiB | 95 MiB | 66 MiB |
| Memory after the load on one core | 117 MiB | 130 MiB | 155 MiB |
| Memory after the load on four cores | 321 MiB | 487 MiB with 4 processes | |

Each password that is being hashed takes 32 MiB, in every runtime. After a load of
session requests alone on four cores, Go used 35 MiB and four Node.js processes 505
MiB.

## What it means

- For all requests except those with a password, one core with Go does the work of 8 to 16 cores with Node.js.
- A sign-in is almost entirely the password hash, which is slow on purpose. Go gains a little there, and Bun hashes faster than Go. One hash alone takes 55 ms in Go, 68 ms in Node.js and 43 ms in Bun.
- A single user does not notice the difference on a server that is not busy. It is at most about two milliseconds in the median here, and the network takes longer.
- A part of the gap does not come from the languages. Better Auth builds its router and endpoints again for each request to `auth.handler`, which a profile of `/ok` shows. This server builds them once.
- `experimental.joins`, which is off by default, makes Node.js 2 to 16% faster in the three requests that read a session or an organization. Go then still answers about 9 to 13 times as many.

## Method

- `goserver/main.go` and `server.mjs` have the same options: email and password, the organization plugin, PostgreSQL, and once with and once without the cookie cache. Rate limits are off, as all requests come from one address. Everything else has its default.
- Servers, database and load generator run on separate physical cores of one machine. In every capacity measurement the core of the server was fully busy; with four cores Go used 3.6 to 3.9 of them.
- Connections to the database: 10 per core for each server.
- The load comes from 500 users over 32 connections per core, 8 for passwords. The tables have 100,000 further users and sessions. Every response has to have status 200 and the expected content.
- Each measurement is one second of load to warm up and four seconds that count, eight for passwords. All servers take turns within a round, and each round begins with another one.
- Response times count from the moment at which a request was due, so that a slow answer also counts for the requests that had to wait for it.

The numbers say nothing about other machines, a database on another host, or your
application. Run it yourself, with processors that fit your machine (`lscpu -e` shows
which ones share a core):

```sh
cd conformance && pnpm install && cd ..
export DB_CPUS=6-9,18-21 LOAD_CPUS=5,10,11,17,22,23
conformance/bench/run.sh -cpus 2 -cores 1 -bun "$(command -v bun)"
conformance/bench/run.sh -cpus 1-4 -cores 4
conformance/bench/run.sh -cpus 2 -cores 1 -starts 10
```

It needs Linux, Docker, Go and Node.js. `-only "get-session;sign-in"` runs some of the
scenarios, `JOINS=1` turns on `experimental.joins` of Better Auth.
