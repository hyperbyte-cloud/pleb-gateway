# Speed

The most requests per second, next to nginx 1.27.5 and Traefik 3.8.3, all tuned and with the same 12 hardware threads. The last three columns are requests per second of CPU time.

| Test | pleb-gateway | nginx | Traefik | pleb-gateway, per CPU s | nginx, per CPU s | Traefik, per CPU s |
|---|---|---|---|---|---|---|
| HTTP, 11 bytes, 1 connection | 14,129 | 13,477 | 5,561 | 26,741 | 25,919 | 4,786 |
| HTTP, 11 bytes, 16 connections | 184,888 | 183,563 | 90,136 | 30,025 | 28,837 | 9,073 |
| HTTP, 11 bytes, 32 connections | 266,531 | 266,762 | 112,078 | 31,280 | 31,467 | 9,756 |
| HTTP, 11 bytes, 128 connections | 396,744 | 407,481 | 119,719 | 35,504 | 36,499 | 10,459 |
| HTTP, 11 bytes, 1,000 connections | 424,535 | 438,064 | 124,005 | 35,700 | 37,260 | 10,489 |
| HTTP, 1 KB, 128 connections | 389,090 | 404,457 | 126,980 | 34,988 | 36,168 | 10,809 |
| HTTP, 100 KB, 32 connections | 96,770 | 91,859 | 62,183 | 10,475 | 10,100 | 5,258 |
| HTTP, 1 KB sent, 128 connections | 366,778 | 366,987 | 112,128 | 32,396 | 32,492 | 9,495 |
| HTTP, 100 KB sent, 32 connections | 88,096 | 88,623 | 52,247 | 9,683 | 9,255 | 4,473 |
| HTTP, 11 bytes, a new connection each, 32 connections | 53,380 | 54,243 | 42,564 | 13,458 | 14,170 | 5,120 |
| HTTPS, 11 bytes, 1 connection | 12,571 | 11,032 | 5,322 | 23,254 | 19,344 | 4,718 |
| HTTPS, 11 bytes, 16 connections | 166,346 | 148,861 | 93,569 | 27,044 | 22,943 | 9,323 |
| HTTPS, 11 bytes, 32 connections | 249,757 | 225,606 | 116,215 | 28,137 | 24,616 | 9,845 |
| HTTPS, 11 bytes, 128 connections | 352,898 | 312,080 | 122,122 | 31,348 | 27,571 | 10,320 |
| HTTPS, 11 bytes, 1,000 connections | 369,699 | 323,564 | 117,789 | 32,054 | 27,803 | 9,938 |
| HTTPS, 1 KB, 128 connections | 344,171 | 304,833 | 121,031 | 30,417 | 26,826 | 10,175 |
| HTTPS, 100 KB, 32 connections | 70,456 | 54,201 | 47,750 | 7,057 | 5,120 | 4,018 |
| HTTPS, 1 KB sent, 128 connections | 323,975 | 307,606 | 107,423 | 28,571 | 26,695 | 9,078 |
| HTTPS, 100 KB sent, 32 connections | 61,296 | 62,325 | 40,273 | 6,251 | 6,355 | 3,491 |
| HTTPS, 11 bytes, a new connection each, 32 connections | 12,819 | 11,384 | 13,230 | 2,850 | 1,982 | 1,932 |
| HTTP/2, 11 bytes, 32 connections | 168,607 | 196,310 | 72,441 | 17,583 | 22,491 | 6,420 |
| HTTP/2, 11 bytes, 128 connections | 221,454 | 282,292 | 79,656 | 19,635 | 25,476 | 6,975 |
| HTTP/2, 11 bytes, 128 connections, 10 requests at once | 324,144 | 426,967 | 89,548 | 28,141 | 37,145 | 7,801 |
| HTTP/2, 1 KB, 128 connections, 10 requests at once | 316,637 | 411,445 | 88,695 | 27,074 | 34,989 | 7,609 |
| HTTP/2, 100 KB, 32 connections, 4 requests at once | 55,048 | 54,912 | 33,721 | 5,381 | 5,330 | 2,850 |

- **HTTPS** is 5 to 30% ahead of nginx, except for 100 KB uploads, where it is 2% behind.
- **Plain HTTP** is within 5% of nginx. nginx is 3 to 4% ahead for small answers with 128 connections or more, and needs 5% less processor time for new connections.
- **HTTP/2** is where nginx is clearly faster: pleb-gateway does 14 to 24% fewer requests with small answers. With 100 KB answers they are level.
- **Traefik** is ahead in one test, new HTTPS connections, by 3% and with more processor time. In the others pleb-gateway does 1.3 to 3.6 times as many requests.

`run.sh` counts a test as won with at least 98% of the other's requests, both per second and per second of CPU time. That makes 16 of 20 against nginx and 19 of 20 against Traefik. With HTTP/2 (`h2.sh`) it is 1 of 5 against nginx and 5 of 5 against Traefik. In runs of the day before against nginx alone it was 14 of 18 with 1,000 host names, and 12 of 18 with access logs on.

What a steady 10,000 requests per second cost, as an ordinary REST service gets them: 100 clients with open connections, four out of five requests fetching 1 KB of JSON, and the fifth sending 512 bytes:

| | pleb-gateway | nginx | Traefik |
|---|---|---|---|
| vCPUs, HTTP | 0.66 | 0.64 | 2.17 |
| vCPUs, HTTPS | 0.70 | 0.91 | 2.29 |
| Memory, HTTP | 7 MB | 32 MB | 144 MB |
| Memory, HTTPS | 10 MB | 35 MB | 147 MB |

At full speed pleb-gateway took 6 to 36 MB of memory, nginx 30 to 55 MB and Traefik 122 to 470 MB. Memory that processes share is counted once.

Measured on 29 December 2026 with pleb-gateway 0.4.0 on an AMD EPYC 7413, in containers on the loopback interface, with one backend. Each number is the median of five rounds. Access logs were off for all, and metrics on for pleb-gateway only. [history](history) has every round. A real network, other processors, and features that the others have and this has not would all give other numbers.
