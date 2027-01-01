import express from "express";
import cookieParser from "cookie-parser";
import { basket } from "./basket";

const app = express();
app.use(cookieParser("plum9"));
app.use("/basket", basket);

export default app;
