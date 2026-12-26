import { DatabaseSync } from "node:sqlite";
import pg from "pg";

export async function openDatabase(url: string): Promise<any> {
	if (url.startsWith("sqlite:")) {
		const db = new DatabaseSync(url.slice("sqlite:".length));
		db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000");
		return db;
	}
	return new pg.Pool({ connectionString: url, max: 5 });
}
