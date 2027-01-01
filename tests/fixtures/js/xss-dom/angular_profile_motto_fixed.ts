import { Component, inject } from "@angular/core";
import { ActivatedRoute } from "@angular/router";

@Component({
  selector: "app-profile-motto",
  template: `<blockquote>{{ motto }}</blockquote>`,
})
export class ProfileMottoComponent {
  private readonly route = inject(ActivatedRoute);
  motto = "";

  ngOnInit(): void {
    this.motto = this.route.snapshot.paramMap.get("motto") ?? "";
  }
}
