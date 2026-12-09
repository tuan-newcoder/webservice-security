const { initDatabase, resetDatabase } = require("./db");

const db = initDatabase();
resetDatabase(db);
console.log("[rest-api-service] SQLite database reset to clean seeded state.");
