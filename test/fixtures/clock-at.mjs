// Preloaded with --import: Date.now() reads as if the process had started at CLOCK_AT
// (test/feeds-publish-day.test.ts).
const real = Date.now.bind(Date);
const offset = Date.parse(process.env.CLOCK_AT ?? "") - real();
if (!Number.isFinite(offset)) throw new Error("clock-at: CLOCK_AT is not a date");
Date.now = () => real() + offset;
