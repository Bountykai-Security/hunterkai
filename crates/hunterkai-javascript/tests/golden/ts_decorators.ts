// Decorators on classes, methods and parameters; field decorators are lowered for their calls.
import { Controller, Get, Post, Body, Param, Injectable } from "@nestjs/common";
@Controller("users")
export class UsersController {
  @Inject() private readonly repo: Repo;
  constructor(private readonly service: UsersService) {}
  @Get(":id")
  findOne(@Param("id") id: string) {
    return this.service.find(id);
  }
  @Post()
  @Roles("admin")
  create(@Body() dto: CreateUserDto, plain: number) {
    return this.service.create(dto);
  }
}
@Injectable
class Plain {}
