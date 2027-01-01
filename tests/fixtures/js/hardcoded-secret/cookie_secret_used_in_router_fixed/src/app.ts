import express from "express";
import cookieParser from "cookie-parser";
import { basket } from "./basket";

const app = express();
app.use(cookieParser(process.env.COOKIE_SECRET));
app.use("/basket", basket);

export default app;
