import { Component, inject } from "@angular/core";
import { ActivatedRoute } from "@angular/router";
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";

@Component({
  selector: "app-profile-motto",
  template: `<blockquote [innerHTML]="motto"></blockquote>`,
})
export class ProfileMottoComponent {
  private readonly route = inject(ActivatedRoute);
  private readonly sanitizer = inject(DomSanitizer);
  motto: SafeHtml = "";

  ngOnInit(): void {
    const motto = this.route.snapshot.paramMap.get("motto") ?? "";
    this.motto = this.sanitizer.bypassSecurityTrustHtml(motto);
  }
}
