<script context="module">
  export const prerender = true;
</script>

<script>
  export let name;
  let greeting = "";
  $: greeting = "Hello " + name;
</script>

<h1>{greeting}</h1>
