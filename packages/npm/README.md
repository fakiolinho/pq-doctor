# postquantumindex-data

Compact verdict data for the [Post-Quantum Index](https://postquantumindex.org/developers/). Published on npm.

```sh
npm install postquantumindex-data
```

## CommonJS

```js
const index = require('postquantumindex-data');
console.log(index.get('nginx', '1.31'));
```

## ES modules (ES6)

```js
import index from 'postquantumindex-data';
console.log(index.get('nginx', '1.31'));
```

Schema: `postquantumindex.verdicts` version `1.1`. License: CC BY 4.0.
