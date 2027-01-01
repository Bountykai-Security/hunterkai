import { Component, OnInit } from "@angular/core";
import { ActivatedRoute } from "@angular/router";
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";

@Component({
  selector: "app-search-banner",
  template: `<p class="banner" [innerHTML]="banner"></p>`,
})
export class SearchBannerComponent implements OnInit {
  banner: SafeHtml = "";

  constructor(private readonly route: ActivatedRoute, private readonly sanitizer: DomSanitizer) {}

  ngOnInit(): void {
    const term: string = this.route.snapshot.queryParams.q ?? "";
    this.banner = this.sanitizer.bypassSecurityTrustHtml(`Results for <b>${term.trim()}</b>`);
  }
}
