test("waits for retry backoff using real timer", async () => {
  await new Promise((resolve) => setTimeout(resolve, 500));
});
