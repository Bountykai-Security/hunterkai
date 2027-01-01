import { IsIn, IsInt, IsOptional, Max, Min } from "class-validator";

export class ReadingsQuery {
  @IsOptional()
  @IsIn(["ASC", "DESC"])
  direction?: string = "ASC";

  @IsInt()
  @Min(1)
  @Max(100)
  size: number;
}
