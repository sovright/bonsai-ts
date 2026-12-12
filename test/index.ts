import { should } from '@paulmillr/jsbt/test.js';
import './cost.test.ts';
import './crosstest.test.ts';
import './hash.test.ts';
import './sign.test.ts';
import './verify.test.ts';

should.runWhen(import.meta.url);
